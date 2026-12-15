"""Testing engine: test inventory, untested modules, weak tests, existing coverage data. ast/text only; nothing is run."""
from __future__ import annotations

import ast
import json
import os
import re
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

from crashlab.engines import STATIC, Ctx, Item, Result

TITLE = "Testing"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000
MAX_ITEMS = 200
TEST_DIRS = {"tests", "test", "__tests__"}
JS_TEST = re.compile(r"\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)$")
JS_CASE = re.compile(r"\b(?:it|test)(?:\.(?:only|each))?\s*\(")
JS_SKIP = re.compile(r"\b(?:it|test|describe)\.(?:skip|todo)\b|\bx(?:it|describe)\s*\(")
SEV = ("critical", "high", "medium", "low", "info")
ASSERT_CALLS = {"raises", "warns", "fail", "deprecated_call"}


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


def _is_py_test(rel: str) -> bool:
    p = PurePosixPath(rel)
    if p.suffix != ".py":
        return False
    return p.name.startswith("test_") or p.stem.endswith("_test") or bool(TEST_DIRS & set(p.parent.parts))


def _marker_skips(decorators: list[ast.expr]) -> bool:
    for d in decorators:
        text = ast.unparse(d).lower()
        if re.search(r"\b(skip|skipif|skipunless|xfail|expectedfailure)\b", text):
            return True
    return False


def _assertive(fn: ast.AST) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, ast.Assert):
            return True
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            if name.startswith("assert") or name in ASSERT_CALLS:
                return True
    return False


def _only_pass(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
               for s in fn.body)


def _trivial_assert(fn: ast.AST) -> bool:
    asserts = [n for n in ast.walk(fn) if isinstance(n, ast.Assert)]
    return bool(asserts) and all(isinstance(a.test, ast.Constant) and bool(a.test.value) for a in asserts)


def _test_functions(tree: ast.Module):
    """Yield (func, class_decorators) for test_* functions at module level and inside classes."""
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            yield node, []
        elif isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test"):
                    yield sub, node.decorator_list


def _frameworks(repo: Path, py_tests: dict[str, ast.Module], files: set[str]) -> set[str]:
    fw: set[str] = set()
    imported: set[str] = set()
    for tree in py_tests.values():
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                imported.update(a.name.split(".")[0] for a in n.names)
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                imported.add(n.module.split(".")[0])
    fw.update(f for f in ("pytest", "unittest", "nose") if f in imported)

    def read(rel: str) -> str:
        try:
            return (repo / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    if "pytest.ini" in files or "conftest.py" in files or any(f.endswith("/conftest.py") for f in files):
        fw.add("pytest")
    if "tox.ini" in files and "pytest" in read("tox.ini"):
        fw.add("pytest")
    if "pyproject.toml" in files and "[tool.pytest" in read("pyproject.toml"):
        fw.add("pytest")
    if "package.json" in files:
        try:
            pkg = json.loads(read("package.json"))
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            fw.update(f for f in ("jest", "vitest", "mocha") if f in deps)
        except (ValueError, AttributeError):
            pass
    return fw


def _coverage(repo: Path, files: set[str]) -> tuple[dict[str, int | float | str], str]:
    """Import existing coverage data. A .coverage file stores only executed lines, so it gives no percentage."""
    try:
        if "coverage.json" in files:
            pct = json.loads((repo / "coverage.json").read_text(encoding="utf-8"))["totals"]["percent_covered"]
            return {"coverage_pct": round(float(pct), 1)}, "coverage.json"
        if "coverage.xml" in files:
            rate = ET.parse(repo / "coverage.xml").getroot().attrib["line-rate"]
            return {"coverage_pct": round(float(rate) * 100, 1)}, "coverage.xml"
        if ".coverage" in files:
            con = sqlite3.connect(f"file:{(repo / '.coverage').as_posix()}?mode=ro", uri=True)
            try:
                ticks = [0]
                def _stop():
                    ticks[0] += 1
                    return 1 if ticks[0] > 2000 else 0  # shortcut: aborts hostile views, ~2M VM steps
                con.set_progress_handler(_stop, 1000)
                rows = con.execute("select numbits from line_bits").fetchall()
            finally:
                con.close()
            return {"coverage_executed_lines": sum(int.from_bytes(r[0], "little").bit_count() for r in rows)}, ".coverage"
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, sqlite3.Error):
        return {}, "unreadable"
    return {}, ""


def analyse(ctx: Ctx) -> Result:
    repo = ctx.repo
    paths = dict(_walk(repo))
    rels = {rel: p for p, rel in paths.items()}
    files = set(rels)

    py_tests: dict[str, ast.Module] = {}
    js_tests: list[str] = []
    bad = 0
    for rel, p in rels.items():
        if _is_py_test(rel):
            try:
                py_tests[rel] = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
            except (SyntaxError, ValueError, OSError):
                bad += 1
        elif JS_TEST.search(rel):
            js_tests.append(rel)

    items: list[Item] = []
    n_funcs = assert_free = skipped = 0
    for rel, tree in py_tests.items():
        for fn, cls_dec in _test_functions(tree):
            n_funcs += 1
            if _marker_skips(fn.decorator_list) or _marker_skips(cls_dec):
                skipped += 1
                items.append(Item(title=f"Skipped or xfail test: {fn.name}", severity="low", path=rel, line=fn.lineno,
                                  detail="Marked skip/xfail, so it does not currently check anything."))
            if _only_pass(fn):
                assert_free += 1
                items.append(Item(title=f"Test does nothing: {fn.name}", severity="medium", path=rel, line=fn.lineno,
                                  detail="The body is only pass or a docstring."))
            elif not _assertive(fn):
                assert_free += 1
                items.append(Item(title=f"Test has no assertion: {fn.name}", severity="medium", path=rel, line=fn.lineno,
                                  detail="No assert, self.assert*, pytest.raises or mock assert found; it could pass "
                                         "without checking a result."))
            elif _trivial_assert(fn):
                assert_free += 1
                items.append(Item(title=f"Test only asserts a constant: {fn.name}", severity="medium", path=rel,
                                  line=fn.lineno, detail="Every assert is on a constant such as `assert True`."))
    for rel in js_tests:
        text = rels[rel].read_text(encoding="utf-8", errors="replace")
        n_funcs += len(JS_CASE.findall(text))
        for m in JS_SKIP.finditer(text):
            skipped += 1
            items.append(Item(title="Skipped JS/TS test", severity="low", path=rel,
                              line=text.count("\n", 0, m.start()) + 1, detail=m.group(0)))

    # Untested modules: no test file imports them directly or through one internal hop.
    test_paths = set(py_tests) | {n.path for n in ctx.graph.nodes if _is_py_test(n.path)}
    out: dict[str, set[str]] = {}
    fan_in: dict[str, int] = {}
    for e in ctx.graph.edges:
        if e.external:
            continue
        out.setdefault(e.source, set()).add(e.target)
        fan_in[e.target] = fan_in.get(e.target, 0) + 1
    covered: set[str] = set()
    for t in test_paths:
        for d in out.get(t, ()):
            covered.add(d)
            covered |= out.get(d, set())
    finding_files = {f.file for f in ctx.findings}
    untested = 0
    for n in ctx.graph.nodes:
        name = PurePosixPath(n.path).name
        if (n.path in test_paths or name in ("conftest.py", "setup.py") or n.path in covered
                or (name == "__init__.py" and not n.defines)):
            continue
        untested += 1
        sev = "high" if n.path in finding_files else "medium" if fan_in.get(n.path, 0) >= 3 else "low"
        why = [f"{fan_in.get(n.path, 0)} modules import it"] if fan_in.get(n.path) else []
        if n.path in finding_files:
            why.append("has scanner findings")
        items.append(Item(title=f"No test imports {n.module}", severity=sev, path=n.path,
                          detail="No test file imports this module, directly or through one hop" + (f" ({'; '.join(why)})" if why else "") + "."))

    fw = _frameworks(repo, py_tests, files)
    if js_tests and not fw & {"jest", "vitest", "mocha"}:
        fw.add("js (unknown runner)")
    cov, cov_src = _coverage(repo, files)
    metrics: dict[str, int | float | str] = {
        "test_files": len(py_tests) + len(js_tests), "test_functions": n_funcs,
        "frameworks": ", ".join(sorted(fw)) or "none detected", "untested_modules": untested,
        "assert_free_tests": assert_free, "skipped_tests": skipped, "unparsed_test_files": bad, **cov}
    items.sort(key=lambda i: SEV.index(i.severity))
    truncated = len(items) > MAX_ITEMS
    cov_txt = (f"coverage data from {cov_src}" if cov else
               "coverage file found but unreadable" if cov_src else "no coverage data")
    if "coverage_executed_lines" in cov:
        cov_txt += " (executed lines only; a .coverage file has no total, so no percentage)"
    summary = (f"{len(py_tests) + len(js_tests)} test files, {n_funcs} test functions, {untested} modules no test "
               f"imports, {assert_free} tests that look assert-free, {skipped} skipped; {cov_txt}."
               + (f" Showing the {MAX_ITEMS} most severe of {len(items)} items." if truncated else ""))
    return Result(title=TITLE, label=STATIC, summary=summary, metrics=metrics, items=items[:MAX_ITEMS])
