from __future__ import annotations

import ast
import configparser
import json
import os
import re
import tomllib
from pathlib import Path, PurePosixPath

from pydantic import BaseModel

from crashlab.ingest import Snapshot

VENDORED = {"node_modules", "venv", ".venv", "site-packages", "build", "dist", ".git"}
MAX_PARSE_BYTES = 1_000_000
UNRESOLVED = "unresolved, not scanned"

LANGS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".go": "go", ".rs": "rust", ".java": "java", ".rb": "ruby", ".php": "php", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cs": "csharp", ".sh": "shell", ".html": "html", ".css": "css", ".sql": "sql",
}
FRAMEWORK_MODULES = {
    "flask": "flask", "fastapi": "fastapi", "django": "django",
    "starlette": "other-web", "aiohttp": "other-web", "tornado": "other-web",
    "torch": "ml", "tensorflow": "ml", "sklearn": "ml", "scikit-learn": "ml",
    "click": "cli", "typer": "cli", "argparse": "cli",
}
MANIFESTS = {
    "pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
    "pdm.lock", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "Cargo.toml",
    "pom.xml", "Gemfile",
}
LOCKFILES = {"poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock"}
CI_NAMES = {".gitlab-ci.yml", "Jenkinsfile", ".travis.yml", "azure-pipelines.yml"}


class Pin(BaseModel):
    name: str
    version: str


class EntryPoint(BaseModel):
    kind: str
    path: str
    detail: str = ""


class Inventory(BaseModel):
    file_count: int = 0
    files_by_language: dict[str, int] = {}
    loc_by_language: dict[str, int] = {}
    not_analysed: list[str] = []
    skipped: list[str] = []  # vendored dirs, oversize files
    python_files: list[str] = []
    syntax_errors: list[str] = []
    frameworks: list[str] = []
    entry_points: list[EntryPoint] = []
    manifests: list[str] = []
    dependency_status: str = "none"  # locked | unresolved | none
    dependency_label: str = ""
    pinned: list[Pin] = []
    docker: list[str] = []
    ci: list[str] = []
    env_files: list[str] = []  # paths only; content never read


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _toml(p: Path) -> dict:
    try:
        return tomllib.loads(p.read_text("utf-8", errors="replace"))
    except (tomllib.TOMLDecodeError, OSError):
        return {}


def _reqs(p: Path) -> tuple[list[Pin], bool]:
    """Returns (pins, all_pinned). Options (-r, -e, --hash) are ignored."""
    pins, loose = [], 0
    for line in p.read_text("utf-8", errors="replace").splitlines():
        line = line.split(" #")[0].split(";")[0].strip()
        if not line or line.startswith("-") or "://" in line:
            loose += line.startswith("-e") or "://" in line
            continue
        m = re.fullmatch(r"([A-Za-z0-9._-]+)(\[[^\]]*\])?\s*===?\s*([A-Za-z0-9._+!-]+)", line)
        if m:
            pins.append(Pin(name=_norm(m[1]), version=m[3]))
        else:
            loose += 1
    return pins, loose == 0 and bool(pins)


def _lock_pins(p: Path) -> list[Pin]:
    if p.name == "Pipfile.lock":
        try:
            data = json.loads(p.read_text("utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError):
            return []
        return [
            Pin(name=_norm(n), version=v["version"].lstrip("="))
            for sec in ("default", "develop")
            for n, v in data.get(sec, {}).items()
            if isinstance(v, dict) and str(v.get("version", "")).startswith("==")
        ]
    pkgs = _toml(p).get("package", [])
    return [Pin(name=_norm(x["name"]), version=x["version"]) for x in pkgs if "name" in x and "version" in x]


def _declared_deps(p: Path) -> list[str]:
    """Dependency names declared (not pinned) in pyproject/setup.cfg/Pipfile; used for status + framework hints."""
    names: list[str] = []
    if p.name == "pyproject.toml":
        d = _toml(p)
        specs = list(d.get("project", {}).get("dependencies", []))
        specs += [s for g in d.get("project", {}).get("optional-dependencies", {}).values() for s in g]
        names = [re.split(r"[\s\[<>=!~;(]", s.strip(), 1)[0] for s in specs]
        names += [k for k in d.get("tool", {}).get("poetry", {}).get("dependencies", {}) if k.lower() != "python"]
    elif p.name == "setup.cfg":
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read_string(p.read_text("utf-8", errors="replace"))
            raw = cp.get("options", "install_requires", fallback="")
        except (configparser.Error, OSError):
            raw = ""
        names = [re.split(r"[\s\[<>=!~;(]", s.strip(), 1)[0] for s in raw.splitlines() if s.strip()]
    elif p.name == "Pipfile":
        names = list(_toml(p).get("packages", {}))
    return [_norm(n) for n in names if n]


def _console_scripts(p: Path) -> list[str]:
    out: list[str] = []
    if p.name == "pyproject.toml":
        d = _toml(p)
        out += list(d.get("project", {}).get("scripts", {}))
        out += list(d.get("tool", {}).get("poetry", {}).get("scripts", {}))
    elif p.name == "setup.cfg":
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read_string(p.read_text("utf-8", errors="replace"))
            raw = cp.get("options.entry_points", "console_scripts", fallback="")
        except (configparser.Error, OSError):
            raw = ""
        out += [ln.split("=")[0].strip() for ln in raw.splitlines() if "=" in ln]
    elif p.name == "setup.py":
        try:
            tree = ast.parse(p.read_text("utf-8", errors="replace"))
        except (SyntaxError, ValueError, OSError):
            return out
        for n in ast.walk(tree):
            if isinstance(n, ast.keyword) and n.arg == "entry_points":
                try:
                    ep = ast.literal_eval(n.value)
                    items = ep.get("console_scripts", []) if isinstance(ep, dict) else []
                    out += [s.split("=")[0].strip() for s in items if isinstance(s, str)]
                except (ValueError, SyntaxError):
                    pass
    return out


def _is_main_guard(n: ast.AST) -> bool:
    return (
        isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
        and isinstance(n.test.left, ast.Name) and n.test.left.id == "__name__"
        and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in n.test.comparators)
    )


def _scan_py(tree: ast.Module, rel: str, mods: set[str], eps: list[EntryPoint]) -> None:
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods.update(a.name.split(".")[0] for a in n.names)
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            mods.add(n.module.split(".")[0])
        elif _is_main_guard(n):
            eps.append(EntryPoint(kind="main-guard", path=rel))
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
            f = n.value.func
            fname = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            if fname in ("Flask", "FastAPI"):
                tgt = n.targets[0].id if isinstance(n.targets[0], ast.Name) else "?"
                eps.append(EntryPoint(kind=fname.lower() + "-app", path=rel, detail=tgt))


def build_inventory(snapshot: Snapshot) -> Inventory:
    root = Path(snapshot.root)
    inv = Inventory()
    files: dict[str, int] = {}
    loc: dict[str, int] = {}
    skipped, mods, eps = [], set(), []
    manifests, docker, ci, env, pyfiles, synerr = [], [], [], [], [], []
    manifest_paths: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        keep = []
        for dn in sorted(dirnames):
            if dn in VENDORED or dn.endswith(".egg-info"):
                skipped.append((d / dn).relative_to(root).as_posix() + "/")
            elif not (d / dn).is_symlink():
                keep.append(dn)
        dirnames[:] = keep
        for fn in sorted(filenames):
            p = d / fn
            if p.is_symlink():
                continue
            rel = p.relative_to(root).as_posix()
            ext = PurePosixPath(fn).suffix.lower()
            lang = LANGS.get(ext, "other")
            files[lang] = files.get(lang, 0) + 1
            if lang != "other":
                try:
                    with open(p, "rb") as f:
                        loc[lang] = loc.get(lang, 0) + sum(1 for ln in f if ln.strip())
                except OSError:
                    pass
            if lang == "python":
                pyfiles.append(rel)
            if fn == "manage.py":
                eps.append(EntryPoint(kind="django-manage", path=rel))
            if ext == ".py" and fn in ("wsgi.py", "asgi.py"):
                eps.append(EntryPoint(kind=fn[:-3], path=rel))
            if fn in MANIFESTS or re.fullmatch(r"requirements.*\.txt", fn):
                manifests.append(rel)
                manifest_paths.append(p)
            if fn.startswith("Dockerfile") or re.fullmatch(r"(docker-)?compose.*\.ya?ml", fn):
                docker.append(rel)
            if fn in CI_NAMES or (".github/workflows/" in "/" + rel and ext in (".yml", ".yaml")):
                ci.append(rel)
            if fn == ".env" or fn.startswith(".env."):
                env.append(rel)

    for rel in sorted(pyfiles):  # parse; per-file failures are recorded, never fatal
        p = root / rel
        try:
            if p.stat().st_size > MAX_PARSE_BYTES:
                skipped.append(rel + " (too large to parse)")
                continue
            _scan_py(ast.parse(p.read_bytes(), filename=rel), rel, mods, eps)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            synerr.append(rel)
        except OSError:
            skipped.append(rel + " (unreadable)")

    # dependencies
    pins: dict[str, str] = {}
    locked = False
    reqs_pinned, reqs_seen, declared = True, False, False
    for p in sorted(manifest_paths):
        try:
            if p.name in LOCKFILES:
                got = _lock_pins(p)
                if got:
                    locked = True
                    pins.update({x.name: x.version for x in got})
                declared = True
            elif re.fullmatch(r"requirements.*\.txt", p.name):
                got, ok = _reqs(p)
                reqs_seen = True
                reqs_pinned &= ok
                pins.update({x.name: x.version for x in got})
                declared = True
            else:
                names = _declared_deps(p)
                declared |= bool(names)
                mods.update(names)
                for s in _console_scripts(p):
                    eps.append(EntryPoint(kind="console_script", path=p.relative_to(root).as_posix(), detail=s))
        except OSError:
            pass
    if locked or (reqs_seen and reqs_pinned and not any(
        # loose pyproject/setup deps alongside pinned requirements still count as unresolved
        _declared_deps(q) for q in manifest_paths if q.name in ("pyproject.toml", "setup.cfg", "Pipfile")
    )):
        inv.dependency_status = "locked"
        inv.pinned = [Pin(name=n, version=v) for n, v in sorted(pins.items())]
    elif declared:
        inv.dependency_status, inv.dependency_label = "unresolved", UNRESOLVED
    if reqs_seen and not locked and not reqs_pinned:
        inv.dependency_status, inv.dependency_label = "unresolved", UNRESOLVED

    fw = {FRAMEWORK_MODULES[_norm(m) if _norm(m) in FRAMEWORK_MODULES else m] for m in mods
          if m in FRAMEWORK_MODULES or _norm(m) in FRAMEWORK_MODULES}
    packaged = any(PurePosixPath(m).name in ("pyproject.toml", "setup.py", "setup.cfg") for m in manifests)
    if any(e.kind == "console_script" for e in eps):
        fw.add("cli")
    if packaged and not fw & {"flask", "fastapi", "django", "other-web"}:
        fw.add("library")
    inv.frameworks = sorted(fw) or ["unknown"]

    inv.file_count = sum(files.values())
    inv.files_by_language = dict(sorted(files.items()))
    inv.loc_by_language = dict(sorted(loc.items()))
    inv.not_analysed = sorted(k for k in files if k != "python")
    inv.skipped = sorted(skipped)
    inv.python_files = sorted(pyfiles)
    inv.syntax_errors = sorted(synerr)
    inv.entry_points = sorted(eps, key=lambda e: (e.path, e.kind, e.detail))
    inv.manifests, inv.docker, inv.ci, inv.env_files = sorted(manifests), sorted(docker), sorted(ci), sorted(env)
    return inv
