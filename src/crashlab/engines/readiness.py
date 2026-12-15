"""Production readiness engine: a checklist of observable signals, not a readiness certificate.

ast and text only; target code is never imported or run.
"""
from __future__ import annotations

import ast
import os
import re
from pathlib import Path

from crashlab.engines import STATIC, Ctx, Item, Result

TITLE = "Production Readiness"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000
MAX_ITEMS = 200
CODE_EXT = {".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".cs", ".mjs", ".cjs", ".jsx", ".tsx"}
HEALTH = re.compile(r"""['"`]/(health|healthz|ready|readyz)\b""")
ENV_USE = re.compile(r"os\.environ|os\.getenv|process\.env|pydantic_settings|BaseSettings|dotenv")
LOG_USE = re.compile(r"^\s*(import logging|from logging|import structlog|from structlog|from loguru)", re.MULTILINE)
TIMEOUT = re.compile(r"\b(requests|httpx)\.(get|post|put|patch|delete|head|request)\(([^)]*)\)", re.DOTALL)
TEST_NAME = re.compile(r"(^test_.*\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$)")
PRINT = re.compile(r"^\s*print\(", re.MULTILINE)


def _walk(repo: Path):
    skipped = 0
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            p = Path(root) / n
            try:
                if p.stat().st_size > MAX_BYTES:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue
            yield p, skipped


def _read(p: Path) -> str | None:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def analyse(ctx: Ctx) -> Result:
    repo = ctx.repo
    files: dict[str, Path] = {}  # repo-relative posix path -> Path
    for p, _ in _walk(repo):
        files[p.relative_to(repo).as_posix()] = p

    def first(pred) -> str | None:
        return next((r for r in sorted(files) if pred(r)), None)

    unreadable = 0
    env_hit = log_hit = health_hit = timeout_hit = type_hit = None
    prints = bare = bare_pass = 0
    for rel, p in sorted(files.items()):
        ext = p.suffix.lower()
        if ext not in CODE_EXT and p.name not in ("pyproject.toml", "setup.cfg", "mypy.ini", "pyrightconfig.json", "tox.ini"):
            continue
        text = _read(p)
        if text is None:
            unreadable += 1
            continue
        if p.name in ("pyproject.toml", "setup.cfg", "mypy.ini", "pyrightconfig.json", "tox.ini"):
            if p.name in ("mypy.ini", "pyrightconfig.json") or re.search(r"\[(tool\.)?(mypy|pyright)", text):
                type_hit = type_hit or rel
            continue
        env_hit = env_hit or (rel if ENV_USE.search(text) else None)
        health_hit = health_hit or (rel if HEALTH.search(text) else None)
        if ext == ".py":
            log_hit = log_hit or (rel if LOG_USE.search(text) else None)
            prints += len(PRINT.findall(text))
            if any(m.group(3) and "timeout" in m.group(3) for m in TIMEOUT.finditer(text)):
                timeout_hit = timeout_hit or rel
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError):
                unreadable += 1
                continue
            for n in ast.walk(tree):
                if isinstance(n, ast.ExceptHandler) and n.type is None:
                    bare += 1
                    if len(n.body) == 1 and isinstance(n.body[0], ast.Pass):
                        bare_pass += 1
                elif isinstance(n, ast.ExceptHandler) and len(n.body) == 1 and isinstance(n.body[0], ast.Pass):
                    bare_pass += 1
        elif TIMEOUT.search(text) is None and re.search(r"\btimeout\b", text) and ext in (".js", ".ts"):
            timeout_hit = timeout_hit or rel

    env_file = first(lambda r: Path(r).name.lower() in (".env.example", ".env.sample", ".env.template", "settings.py", "config.py"))
    ci = first(lambda r: r.startswith(".github/workflows/") or r.lower() in (".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml"))
    docker = first(lambda r: Path(r).name == "Dockerfile" or Path(r).name.startswith("Dockerfile."))
    dtext = (_read(files[docker]) or "") if docker else ""
    tests = first(lambda r: bool(TEST_NAME.search(Path(r).name)) or r.startswith(("tests/", "test/")))
    readme = first(lambda r: "/" not in r and r.lower().startswith("readme"))
    docs = readme or first(lambda r: r.lower().startswith("docs/"))
    lic = first(lambda r: "/" not in r and r.lower().split(".")[0] in ("license", "licence", "copying"))
    lock = first(lambda r: Path(r).name in ("uv.lock", "poetry.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Pipfile.lock", "go.sum"))
    if not lock:
        for r in sorted(files):
            if re.fullmatch(r"requirements[^/]*\.txt", Path(r).name.lower()) and re.search(r"^[\w.\-\[\]]+==", _read(files[r]) or "", re.MULTILINE):
                lock = r
                break

    # (label, evidence path or None, present detail, missing detail, severity if missing)
    checks = [
        ("environment config", env_file or env_hit, "env/settings usage found", "no .env.example, settings module or env variable use found", "medium"),
        ("logging", log_hit, f"logging library imported ({prints} bare print calls seen)",
         f"no logging/structlog/loguru import found ({prints} bare print calls seen)", "medium"),
        ("health endpoint", health_hit, "a /health, /healthz or /ready route string found", "no /health, /healthz or /ready route string found", "medium"),
        ("CI config", ci, "CI configuration file present", "no CI configuration file found", "medium"),
        ("Dockerfile", docker, "Dockerfile present", "no Dockerfile found (fine if you do not ship containers)", "low"),
        ("Dockerfile non-root USER", docker and re.search(r"^USER\s+(?!root\b)\S+", dtext, re.MULTILINE | re.IGNORECASE) and docker,
         "Dockerfile sets a non-root USER", "Dockerfile has no non-root USER, so the container could run as root" if docker else "no Dockerfile to check", "low" if docker else None),
        ("Dockerfile HEALTHCHECK", docker and re.search(r"^HEALTHCHECK\b", dtext, re.MULTILINE | re.IGNORECASE) and docker,
         "Dockerfile defines HEALTHCHECK", "Dockerfile has no HEALTHCHECK" if docker else "no Dockerfile to check", "low" if docker else None),
        ("tests present", tests, "test files found", "no test files found", "medium"),
        ("documentation", docs, "README or docs/ present", "no README or docs/ found", "medium"),
        ("license", lic, "license file present", "no LICENSE file found", "low"),
        ("dependency pinning", lock, "lock file or == pinned requirements present", "no lock file or == pinned requirements found", "medium"),
        ("error handling", None if (bare or bare_pass) else "ok",
         "no bare except or except-pass found in Python files", f"{bare} bare except and {bare_pass} except-pass handlers could hide failures", "low"),
        ("timeouts", timeout_hit, "timeout= used on HTTP calls", "no timeout= on requests/httpx calls found (or none used)", "low"),
        ("type checking config", type_hit, "mypy or pyright configuration found", "no mypy or pyright configuration found", "low"),
    ]
    items: list[Item] = []
    passed = missing = 0
    for label, ev, ok_d, miss_d, sev in checks:
        if ev:
            passed += 1
            ev_s = ev if isinstance(ev, str) and ev != "ok" else ""
            items.append(Item(title=f"PASS: {label}", severity="info", path=ev_s, detail=f"{ok_d}" + (f" (evidence: {ev_s})" if ev_s else "")))
        elif sev is None:
            continue  # prerequisite absent, already reported by the Dockerfile check
        else:
            missing += 1
            items.append(Item(title=f"MISSING: {label}", severity=sev, detail=miss_d))
    secrets = [f for f in ctx.findings if "secret" in f.category.lower()]
    if secrets:
        items.append(Item(title="RISK: secrets found by scanners", severity="high", path=secrets[0].file, line=secrets[0].line,
                          detail=f"{len(secrets)} secret-like findings from scanners; values are not shown here"))
    total = passed + missing
    items.sort(key=lambda i: ("critical", "high", "medium", "low", "info").index(i.severity))
    pct = round(100 * passed / total, 1) if total else 0.0
    summary = (f"Checklist of observable signals, not a readiness certificate: {passed} of {total} checks show a signal "
               f"({pct}% signal ratio only). A pass means a file or pattern exists, not that it works.")
    metrics: dict[str, int | float | str] = {"checks": total, "passed": passed, "missing": missing, "score_pct": pct,
                                             "secret_findings": len(secrets), "unreadable_files": unreadable}
    return Result(title=TITLE, label=STATIC, summary=summary, metrics=metrics, items=items[:MAX_ITEMS])
