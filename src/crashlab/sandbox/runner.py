"""Docker sandbox runner. Argv lists only, never a shell. Dependencies are NOT installed (no network)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from pydantic import BaseModel, Field

from crashlab.engines import MEASURED
from crashlab.ingest.core import Limits as IngestLimits
from crashlab.ingest.core import _copy_tree

PYTEST_CMD = ["python", "-m", "pytest", "-q", "-x", "--no-header", "-p", "no:cacheprovider"]
SKIP_DIRS = ("node_modules", ".venv")  # pruned after the ingest copy; .git is skipped by _copy_tree
OUTPUT_CAP = 1024 * 1024  # total bytes read from the container before it is killed
TAIL = 4096
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/:-]*$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ENV_KEY_RE = re.compile(r"^(CRASHLAB_[A-Z0-9_]*|PYTHONPATH|PYTHONHASHSEED)$")  # extra env keys a caller may add (never from a request)
ENV_VAL_RE = re.compile(r"^[A-Za-z0-9_.,:/=+-]{0,200}$")
MOUNT_TARGET_RE = re.compile(r"^/crashlab(/[A-Za-z0-9._-]+)*$")  # extra mounts exist only under /crashlab
ENV_WHITELIST = {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}


class Limits(BaseModel):
    pids: int = Field(128, ge=16, le=4096)
    memory: str = Field("512m", pattern=r"^\d+[mg]$")
    cpus: float = Field(1.0, gt=0, le=16)


class SandboxResult(BaseModel):
    label: str = MEASURED
    ok: bool = False
    exit_code: int | None = None
    passed: int = 0
    failed: int = 0
    errors: int = 0
    duration_s: float = 0.0
    stdout_tail: str = ""
    stderr_tail: str = ""
    timed_out: bool = False
    truncated: bool = False  # output cap hit, container killed
    container: str = ""


def build_command(repo: Path, image: str, cmd: list[str], limits: Limits, name: str | None = None,
                  digest: str | None = None, extra_ro_mounts: list[tuple[Path, str]] | None = None,
                  env: dict[str, str] | None = None) -> list[str]:
    """`digest` (sha256:...) pins the image; default None = mutable tag, operator must pre-pull (documented)."""
    if not IMAGE_RE.fullmatch(image) or (digest is not None and not DIGEST_RE.fullmatch(digest)):
        raise ValueError("invalid image or digest")
    if "," in str(repo):  # --mount splits options on commas
        raise ValueError("repo path must not contain a comma")
    for k, v in (env or {}).items():
        if not ENV_KEY_RE.fullmatch(k) or not ENV_VAL_RE.fullmatch(v):
            raise ValueError("env key must be CRASHLAB_*, PYTHONPATH or PYTHONHASHSEED with a plain value")
    mounts = []
    for src, target in extra_ro_mounts or []:
        if "," in str(src) or not MOUNT_TARGET_RE.fullmatch(target) or ".." in target:
            raise ValueError("invalid extra mount")
        mounts += ["--mount", f"type=bind,source={src},target={target},readonly"]
    name = name or f"crashlab-{uuid.uuid4().hex}"
    argv = [
        "docker", "run", "--rm", "--pull", "never", "--log-driver", "none", "--name", name,
        "--network", "none",
        "--user", "65534:65534",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(limits.pids),
        "--memory", limits.memory,
        "--memory-swap", limits.memory,
        "--cpus", str(limits.cpus),
        "--mount", f"type=bind,source={repo},target=/work,readonly",
        *mounts,
        "-w", "/work",
    ]
    for k, v in {**ENV_WHITELIST, **(env or {})}.items():
        argv += ["--env", f"{k}={v}"]
    return argv + [image + (f"@{digest}" if digest else ""), *cmd]


def docker_available() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


_SECRET = re.compile(
    r"(?i)(gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|(?:token|secret|password|passwd|api[_-]?key)\s*[=:]\s*\S+)"
)


def redact(text: str) -> str:
    return _SECRET.sub("[REDACTED]", text)


def _tail(text: str) -> str:
    return redact(text[-TAIL:])  # tail first; a key cut at the boundary is a shortcut risk, see threat model


def parse_summary(out: str) -> tuple[int, int, int]:
    """Return (passed, failed, errors) from the last pytest summary line."""
    p = f = e = 0
    for line in reversed(out.splitlines()):
        if re.search(r"\b(passed|failed|error|errors)\b", line) and re.search(r" in [\d.]+s", line):
            for n, word in re.findall(r"(\d+) (passed|failed|errors?)", line):
                if word == "passed":
                    p = int(n)
                elif word == "failed":
                    f = int(n)
                else:
                    e = int(n)
            break
    return p, f, e


def _copy_repo(src: Path, dst: Path) -> None:
    """Ingest copy: prunes symlinks/junctions, enforces a size budget. Copies by content, so hardlinks become plain files."""
    _copy_tree(src, dst, IngestLimits())
    for name in SKIP_DIRS:
        for d in dst.rglob(name):
            shutil.rmtree(d, ignore_errors=True)


def _drain(stream, buf: bytearray, total: list[int], over: threading.Event) -> None:
    while chunk := stream.read(65536):
        buf += chunk
        del buf[:-TAIL]  # keep only the last TAIL bytes
        total[0] += len(chunk)
        if total[0] > OUTPUT_CAP:
            over.set()
            return


def _rm(name: str) -> None:
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def run_tests(repo: Path, image: str = "python:3.12-slim", timeout: int = 120, limits: Limits | None = None,
              digest: str | None = None, cmd: list[str] | None = None,
              extra_ro_mounts: list[tuple[Path, str]] | None = None, env: dict[str, str] | None = None) -> SandboxResult:
    limits = limits or Limits()
    name = f"crashlab-{uuid.uuid4().hex}"
    res = SandboxResult(container=name)
    tmp = Path(tempfile.mkdtemp(prefix="crashlab-sbx-"))
    os.chmod(tmp, 0o755)  # container runs as uid 65534; mkdtemp's 0700 would block it on native Linux (unverified there)
    start = time.monotonic()
    started = False
    try:
        _copy_repo(Path(repo), tmp)
        argv = build_command(tmp, image, cmd or PYTEST_CMD, limits, name, digest, extra_ro_mounts, env)
        started = True
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        bufs, total, over = (bytearray(), bytearray()), [0], threading.Event()
        threads = [threading.Thread(target=_drain, args=(st, b, total, over), daemon=True)
                   for st, b in zip((proc.stdout, proc.stderr), bufs, strict=True)]
        for t in threads:
            t.start()
        while proc.poll() is None and not over.is_set() and time.monotonic() - start < timeout:
            time.sleep(0.05)
        if proc.poll() is None:
            res.truncated = over.is_set()
            res.timed_out = not res.truncated
            _rm(name)
            proc.kill()
        res.exit_code = proc.wait()
        for t in threads:
            t.join(5)
        out, err = bufs[0].decode("utf-8", "replace"), bufs[1].decode("utf-8", "replace")
        res.passed, res.failed, res.errors = parse_summary(out)
        res.stdout_tail, res.stderr_tail = _tail(out), _tail(err)
        res.ok = res.exit_code == 0 and not res.timed_out and not res.truncated
    finally:
        if started:
            _rm(name)  # before rmtree: never delete the mount under a live container
        res.duration_s = round(time.monotonic() - start, 2)
        shutil.rmtree(tmp, ignore_errors=True)
    return res


run_tests_with = run_tests  # name used by faults/breakpoint/replay/profile; same function, extra keyword args
