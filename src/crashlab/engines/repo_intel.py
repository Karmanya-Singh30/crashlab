"""Repo intelligence engine: static map of endpoints, data models, config files and module structure. ast/regex only."""
from __future__ import annotations

import ast
import os
import re
from collections import Counter
from pathlib import Path, PurePosixPath

from crashlab.engines import STATIC, Ctx, Item, Result

TITLE = "Repo Intelligence"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000
MAX_ITEMS = 200
MAX_MODULES = 30
HTTP = {"get", "post", "put", "delete", "patch", "head", "options", "websocket", "route", "api_route"}
JS_ROUTE = re.compile(r"""\b(?:app|router|server)\.(get|post|put|delete|patch|all)\(\s*['"`]([^'"`\n]+)['"`]""")
CREATE_TABLE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?([\w.]+)", re.IGNORECASE)
CONFIG_DIRS = {"config", "configs", "conf", "settings", ".github", ".circleci"}
CONFIG_EXT = {".ini", ".toml", ".yaml", ".yml", ".cfg"}
CONFIG_NAMES = {
    "dockerfile": "docker", "makefile": "build", "pyproject.toml": "python project", "setup.py": "python packaging",
    "setup.cfg": "python packaging", "package.json": "node project", "jenkinsfile": "ci",
    ".gitlab-ci.yml": "ci", "azure-pipelines.yml": "ci", "tox.ini": "test config", "pytest.ini": "test config",
}
SCHEMA_BASES = {"BaseModel", "SQLModel"}
ORM_CALLS = {"Column", "mapped_column", "relationship", "ForeignKey"}


def _walk(repo: Path):
    for d, dirs, files in os.walk(repo):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            p = Path(d) / f
            try:
                if p.stat().st_size <= MAX_BYTES:
                    yield p, PurePosixPath(p.relative_to(repo)).as_posix()
            except OSError:
                continue


def _config_kind(rel: str) -> str:
    p = PurePosixPath(rel)
    low = p.name.lower()
    if low in CONFIG_NAMES:
        return CONFIG_NAMES[low]
    if low.startswith("dockerfile"):
        return "docker"
    if low.startswith("docker-compose") and p.suffix in (".yml", ".yaml"):
        return "docker compose"
    if low.startswith("requirements") and p.suffix == ".txt":
        return "python dependencies"
    if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
        return "environment (values not read)"
    if "workflows" in p.parts and ".github" in p.parts or ".circleci" in p.parts:
        return "ci"
    if p.suffix in CONFIG_EXT and (len(p.parts) == 1 or CONFIG_DIRS & set(p.parts[:-1])):
        return f"{p.suffix[1:]} config"
    return ""


def _str(n: ast.AST | None) -> str | None:
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def _base_names(c: ast.ClassDef) -> set[str]:
    return {b.id if isinstance(b, ast.Name) else b.attr for b in c.bases if isinstance(b, (ast.Name, ast.Attribute))}


def _py_endpoints(tree: ast.Module, rel: str) -> list[Item]:
    out: list[Item] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for d in fn.decorator_list:
            if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in HTTP):
                continue
            route = _str(d.args[0]) if d.args else _str(next((k.value for k in d.keywords if k.arg == "path"), None))
            if route is None:
                continue
            method = d.func.attr.upper()
            if d.func.attr in ("route", "api_route"):
                ms = next((k.value for k in d.keywords if k.arg == "methods"), None)
                names = [_str(e) for e in ms.elts] if isinstance(ms, (ast.List, ast.Tuple, ast.Set)) else []
                method = "/".join(m.upper() for m in names if m) or "GET"
            out.append(Item(title=f"Endpoint: {method} {route}", path=rel, line=fn.lineno,
                            detail=f"handler {fn.name}"))
    return out


def _django_urls(tree: ast.Module, rel: str) -> list[Item]:
    out: list[Item] = []
    for n in ast.walk(tree):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("path", "re_path")
                and len(n.args) >= 2 and (route := _str(n.args[0])) is not None):
            h = ast.unparse(n.args[1])
            out.append(Item(title=f"Endpoint: ANY /{route.lstrip('/')}", path=rel, line=n.lineno,
                            detail=f"Django {n.func.id}, handler {h[:80]}"))
    return out


def _model(c: ast.ClassDef, rel: str) -> Item | None:
    bases = _base_names(c)
    calls = {x.func.id if isinstance(x.func, ast.Name) else x.func.attr for x in ast.walk(c)
             if isinstance(x, ast.Call) and isinstance(x.func, (ast.Name, ast.Attribute))}
    fields: list[str] = []
    for s in c.body:
        if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
            fields.append(s.target.id)
        elif isinstance(s, ast.Assign) and isinstance(s.value, ast.Call):
            fields += [t.id for t in s.targets if isinstance(t, ast.Name)]
    if calls & ORM_CALLS and "BaseModel" not in bases:
        kind = "SQLAlchemy"
    elif "Model" in bases:
        kind = "Django"
    elif bases & SCHEMA_BASES:
        kind = "schema"
    else:
        return None
    return Item(title=f"Model ({kind}): {c.name}", path=rel, line=c.lineno,
                detail=f"bases {', '.join(sorted(bases))}; fields: {', '.join(fields[:25]) or 'none found'}")


def analyse(ctx: Ctx) -> Result:
    endpoints: list[Item] = []
    models: list[Item] = []
    configs: list[Item] = []
    exts: Counter[str] = Counter()
    sizes: dict[str, int] = {}
    bad = 0
    for p, rel in _walk(ctx.repo):
        ext = p.suffix.lower().lstrip(".")
        if ext:
            exts[ext] += 1
        kind = _config_kind(rel)
        if kind:
            configs.append(Item(title=f"Config: {rel}", path=rel, detail=kind))
        if ext not in ("py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "sql"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            bad += 1
            continue
        sizes[rel] = len(text)
        if ext == "py":
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError):
                bad += 1
                continue
            endpoints += _py_endpoints(tree, rel)
            if PurePosixPath(rel).name.startswith("urls"):
                endpoints += _django_urls(tree, rel)
            models += [m for c in ast.walk(tree) if isinstance(c, ast.ClassDef) and (m := _model(c, rel))]
        elif ext != "sql":
            for m in JS_ROUTE.finditer(text):
                endpoints.append(Item(title=f"Endpoint: {m.group(1).upper()} {m.group(2)}", path=rel,
                                      line=text.count("\n", 0, m.start()) + 1, detail="Express-style route (regex match)"))
        if ext in ("py", "sql"):
            for m in CREATE_TABLE.finditer(text):
                models.append(Item(title=f"Model (SQL table): {m.group(1)}", path=rel,
                                   line=text.count("\n", 0, m.start()) + 1, detail="raw CREATE TABLE statement"))

    n_classes = n_funcs = 0
    mods: list[tuple[int, Item]] = []
    for n in ctx.graph.nodes:
        classes = n.bases or {}
        funcs = [d for d in (n.defines or []) if d not in classes]
        n_classes += len(classes)
        n_funcs += len(funcs)
        if classes or funcs:
            cls = ", ".join(f"{c}({', '.join(b)})" if b else c for c, b in classes.items())
            mods.append((sizes.get(n.path, 0), Item(
                title=f"Module: {n.module}", path=n.path,
                detail=f"classes: {cls or 'none'}; functions: {', '.join(funcs[:20]) or 'none'}")))
    mods.sort(key=lambda t: -t[0])

    items = endpoints + models + configs + [i for _, i in mods[:MAX_MODULES]]
    truncated = len(items) > MAX_ITEMS
    langs = ",".join(f"{e}:{c}" for e, c in exts.most_common(10))
    metrics: dict[str, int | float | str] = {
        "endpoints": len(endpoints), "models": len(models), "config_files": len(configs), "classes": n_classes,
        "functions": n_funcs, "languages": langs or "none", "unparsed_files": bad}
    summary = (f"{len(endpoints)} endpoints, {len(models)} models/schemas, {len(configs)} config files, "
               f"{n_classes} classes and {n_funcs} top-level functions found by static reading; routes and models "
               f"could be missed when built dynamically."
               + (f" Showing the first {MAX_ITEMS} of {len(items)} items." if truncated else ""))
    return Result(title=TITLE, label=STATIC, summary=summary, metrics=metrics, items=items[:MAX_ITEMS])
