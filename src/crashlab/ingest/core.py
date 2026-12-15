from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel

CHUNK = 64 * 1024
RATIO_MIN_BYTES = 1024 * 1024  # tiny files compress absurdly well legitimately
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
NESTED_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".jar"}
GITHUB_RE = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?")


class Limits(BaseModel):
    max_total_bytes: int = 200 * 1024 * 1024
    max_files: int = 20_000
    max_file_bytes: int = 25 * 1024 * 1024
    max_ratio: int = 100
    max_path_len: int = 240
    clone_timeout_s: int = 120


class IngestError(Exception):
    """code is stable and machine-readable; message never contains host paths."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


class Skip(BaseModel):
    path: str
    reason: str


class Snapshot(BaseModel):
    root: Path
    source: Literal["zip", "github", "local"]
    commit_sha: str | None = None
    file_count: int = 0
    bytes: int = 0
    skipped: list[Skip] = []


class _Budget:
    """Counts what is actually written; header sizes are never trusted."""

    def __init__(self, limits: Limits):
        self.limits, self.files, self.total = limits, 0, 0

    def add_file(self) -> None:
        self.files += 1
        if self.files > self.limits.max_files:
            raise IngestError("too_many_files")

    def copy(self, src, out: Path, compressed: int | None = None) -> int:
        n = 0
        with open(out, "wb") as f:
            while chunk := src.read(CHUNK):
                n += len(chunk)
                self.total += len(chunk)
                if n > self.limits.max_file_bytes:
                    raise IngestError("file_too_large")
                if self.total > self.limits.max_total_bytes:
                    raise IngestError("total_too_large")
                if compressed is not None and n > RATIO_MIN_BYTES and n > self.limits.max_ratio * max(compressed, 1):
                    raise IngestError("compression_ratio")
                f.write(chunk)
        return n


def _prepare(dest: Path) -> Path:
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise IngestError("dest_not_empty")
    dest.mkdir(parents=True, exist_ok=True)
    return dest.resolve()


def _rmtree(p: Path) -> None:
    def fix(func, path, *_):
        os.chmod(Path(path).parent, 0o700)  # POSIX: unlinking needs write on the parent dir, which _read_only removed
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        func(path)

    shutil.rmtree(p, onexc=fix, ignore_errors=False) if p.exists() else None


def _read_only(root: Path) -> None:
    for dirpath, dirs, files in os.walk(root):
        for name in files:
            os.chmod(Path(dirpath, name), stat.S_IREAD)
    if os.name != "nt":  # Windows dir read-only bit does not block writes
        for dirpath, _, _ in os.walk(root, topdown=False):
            os.chmod(dirpath, 0o555)


def _bad_path(name: str, limits: Limits) -> str | None:
    if "\\" in name:
        return "backslash"
    if len(name) > limits.max_path_len:
        return "path_too_long"
    if any(ord(c) < 32 for c in name):
        return "control_char"
    parts = PurePosixPath(name).parts
    if name.startswith("/") or not parts:
        return "absolute_path"
    for p in parts:
        if p in ("..", "."):
            return "traversal"
        if ":" in p:
            return "drive_or_stream"  # C:x and file.py:stream
        if p.split(".")[0].rstrip(" ").lower() in RESERVED:
            return "reserved_name"
        if p != p.rstrip(". "):
            return "trailing_dot_or_space"
    return None


def _finish(root, source, budget, skipped, sha=None) -> Snapshot:
    _read_only(root)
    return Snapshot(root=root, source=source, commit_sha=sha, file_count=budget.files,
                    bytes=budget.total, skipped=skipped)


def import_zip(path: Path, dest: Path, limits: Limits | None = None) -> Snapshot:
    limits = limits or Limits()
    root = _prepare(dest)
    budget, skipped, seen = _Budget(limits), [], set()
    try:
        archive_size = max(Path(path).stat().st_size, 1)
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > limits.max_files * 2:  # dirs and skips count here
                raise IngestError("too_many_files")
            for zi in infos:
                name = zi.filename
                if zi.flag_bits & 1:
                    raise IngestError("encrypted", name)
                if zi.is_dir():
                    continue
                if (reason := _bad_path(name, limits)) is not None:
                    skipped.append(Skip(path=name, reason=reason))
                    continue
                if stat.S_ISLNK(zi.external_attr >> 16):
                    skipped.append(Skip(path=name, reason="symlink"))
                    continue
                if PurePosixPath(name).suffix.lower() in NESTED_EXT:
                    skipped.append(Skip(path=name, reason="nested_archive"))
                    continue
                key = name.casefold()
                if key in seen:
                    skipped.append(Skip(path=name, reason="duplicate_or_case_collision"))
                    continue
                seen.add(key)
                out = root.joinpath(*PurePosixPath(name).parts)
                if not out.resolve().is_relative_to(root):
                    skipped.append(Skip(path=name, reason="traversal"))
                    continue
                budget.add_file()
                try:  # case-colliding dirs/files and OS-invalid names raise OSError: skip, don't 500
                    out.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(zi) as src:
                        budget.copy(src, out, zi.compress_size)
                except OSError:
                    skipped.append(Skip(path=name, reason="unwritable_name"))
            if budget.total > RATIO_MIN_BYTES and budget.total > limits.max_ratio * archive_size:
                raise IngestError("compression_ratio")
    except zipfile.BadZipFile as e:
        _rmtree(root)
        raise IngestError("bad_archive") from e
    except RuntimeError as e:  # zipfile raises this for encrypted/unsupported
        _rmtree(root)
        raise IngestError("bad_archive") from e
    except BaseException:
        _rmtree(root)
        raise
    return _finish(root, "zip", budget, skipped)


def _copy_tree(src: Path, root: Path, limits: Limits) -> tuple[_Budget, list[Skip]]:
    budget, skipped = _Budget(limits), []
    for dirpath, dirs, files in os.walk(src):
        rel = Path(dirpath).relative_to(src)
        keep = []
        for d in dirs:
            p = Path(dirpath, d)
            if d == ".git":
                continue
            if p.is_symlink() or os.path.isjunction(p):
                skipped.append(Skip(path=(rel / d).as_posix(), reason="symlink_or_junction"))
            else:
                keep.append(d)
        dirs[:] = keep
        (root / rel).mkdir(parents=True, exist_ok=True)
        for f in files:
            p = Path(dirpath, f)
            relf = (rel / f).as_posix()
            if p.is_symlink():
                skipped.append(Skip(path=relf, reason="symlink"))
            elif not p.is_file():
                skipped.append(Skip(path=relf, reason="special_file"))
            elif len(relf) > limits.max_path_len:
                skipped.append(Skip(path=relf, reason="path_too_long"))
            else:
                budget.add_file()
                with open(p, "rb") as s:
                    budget.copy(s, root / rel / f)
    return budget, skipped


def import_local(path: Path, dest: Path, limits: Limits | None = None) -> Snapshot:
    limits, src = limits or Limits(), Path(path).resolve()
    if not src.is_dir():
        raise IngestError("not_a_directory")
    root = _prepare(dest)
    if root.is_relative_to(src):
        raise IngestError("dest_inside_source")
    try:
        budget, skipped = _copy_tree(src, root, limits)
    except BaseException:
        _rmtree(root)
        raise
    return _finish(root, "local", budget, skipped)


def _git(args: list[str], timeout: int) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    try:
        r = subprocess.run(["git", *args], capture_output=True, text=True, timeout=timeout,
                           env=env, check=False)
    except FileNotFoundError as e:
        raise IngestError("git_unavailable") from e
    except subprocess.TimeoutExpired as e:
        raise IngestError("clone_timeout") from e
    if r.returncode != 0:
        raise IngestError("git_failed")  # stderr may hold paths/urls; not surfaced
    return r.stdout.strip()


def import_github(url: str, dest: Path, limits: Limits | None = None) -> Snapshot:
    limits = limits or Limits()
    m = GITHUB_RE.fullmatch(url)
    if not m or m[1] in (".", "..") or m[2] in (".", ".."):
        raise IngestError("bad_url", "only https://github.com/<owner>/<repo> is accepted")
    root = _prepare(dest)
    tmp = Path(tempfile.mkdtemp(prefix="crashlab-clone-"))
    try:
        clone = tmp / "repo"
        _git(["-c", f"core.hooksPath={os.devnull}", "-c", "protocol.file.allow=never",
              "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
              "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
              "-c", "core.symlinks=false",
              "clone", "--depth", "1", "--no-tags", "--single-branch", "--no-recurse-submodules",
              "--", f"https://github.com/{m[1]}/{m[2]}.git", str(clone)], limits.clone_timeout_s)
        sha = _git(["-C", str(clone), "rev-parse", "HEAD"], 30)
        _rmtree(clone / ".git")
        budget, skipped = _copy_tree(clone, root, limits)  # enforces caps, drops links
    except BaseException:
        _rmtree(root)
        raise
    finally:
        _rmtree(tmp)
    return _finish(root, "github", budget, skipped, sha)
