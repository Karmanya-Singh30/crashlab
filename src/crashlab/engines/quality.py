"""Code quality engine: complexity, size, unused names, import cycles, coupling, hints, docs, duplicates.

ast and text only; target code is never imported or run.
"""
from __future__ import annotations

import ast
import hashlib
import os
from collections import defaultdict
from pathlib import Path

from crashlab.engines import STATIC, Ctx, Item, Result

TITLE = "Code Quality"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000
MAX_ITEMS = 200
WINDOW = 6
MIN_WINDOW_CHARS = 120  # shortcut: skips windows of boilerplate like closing brackets; tune if duplicates are missed
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _complexity(fn: ast.AST) -> int:
    n = 1
    for x in ast.walk(fn):
        if isinstance(x, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
                          ast.With, ast.AsyncWith, ast.comprehension)):
            n += 1 + (len(x.ifs) if isinstance(x, ast.comprehension) else 0)
        elif isinstance(x, ast.BoolOp):
            n += len(x.values) - 1
    return n


def _params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.arg]:
    a = fn.args
    ps = [*a.posonlyargs, *a.args, *a.kwonlyargs, *([a.vararg] if a.vararg else []), *([a.kwarg] if a.kwarg else [])]
    return [p for p in ps if p.arg not in ("self", "cls")]


def _used_names(tree: ast.AST) -> set[str]:
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Store)}
    for n in ast.walk(tree):  # names listed in __all__ or quoted in annotations count as used
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.isidentifier():
            used.add(n.value)
    return used


def _unused_imports(tree: ast.Module) -> list[tuple[str, int]]:
    used = _used_names(tree)
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import) or (isinstance(n, ast.ImportFrom) and n.module != "__future__"):
            for a in n.names:
                if a.name == "*":
                    continue
                bound = a.asname or a.name.split(".")[0]
                if bound not in used and not bound.startswith("_"):
                    out.append((bound, n.lineno))
    return out


def _unused_locals(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[str, int]]:
    loaded = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Store)}
    declared = {x for n in ast.walk(fn) if isinstance(n, (ast.Global, ast.Nonlocal)) for x in n.names}
    if "locals" in loaded:
        return []
    out: dict[str, int] = {}
    for n in ast.walk(fn):
        targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, ast.AnnAssign) and n.value else []
        for t in targets:
            if isinstance(t, ast.Name) and t.id not in loaded | declared and not t.id.startswith("_"):
                out.setdefault(t.id, t.lineno)
    return list(out.items())


def _sccs(adj: dict[str, set[str]]) -> list[list[str]]:
    """Iterative Tarjan; returns components with more than one node."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on: set[str] = set()
    out: list[list[str]] = []
    for root in list(adj):
        if root in index:
            continue
        work = [(root, iter(sorted(adj[root])))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            for w in it:
                if w not in index:
                    index[w] = low[w] = len(index)
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(sorted(adj.get(w, ())))))
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            else:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[v])
                if low[v] == index[v]:
                    comp = []
                    while True:
                        w = stack.pop()
                        on.discard(w)
                        comp.append(w)
                        if w == v:
                            break
                    if len(comp) > 1:
                        out.append(sorted(comp))
    return out


def _py_files(repo: Path) -> list[Path]:
    out = []
    for d, dirs, files in os.walk(repo):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not (Path(d) / x).is_symlink())
        out += [Path(d) / f for f in sorted(files) if f.endswith(".py") and not (Path(d) / f).is_symlink()]
    return out


def _dup_blocks(lines_by_file: dict[str, list[tuple[int, str]]]) -> list[tuple[str, int, int, list[str]]]:
    """(path, first line, line count, other files) for each run of windows shared by 2+ files."""
    where: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for f, ls in lines_by_file.items():
        for i in range(len(ls) - WINDOW + 1):
            txt = "\n".join(t for _, t in ls[i:i + WINDOW])
            if len(txt) >= MIN_WINDOW_CHARS:
                where[hashlib.sha1(txt.encode()).hexdigest()].append((f, i))
    dup: dict[tuple[str, int], set[str]] = {}
    for locs in where.values():
        files = {f for f, _ in locs}
        if len(files) > 1:
            for f, i in locs:
                dup.setdefault((f, i), set()).update(files - {f})
    out = []
    for f in sorted({k[0] for k in dup}):
        idx = sorted(i for (g, i) in dup if g == f)
        start = prev = idx[0]
        for i in [*idx[1:], None]:
            if i is None or i != prev + 1:
                ls = lines_by_file[f]
                others = sorted(set().union(*(dup[(f, j)] for j in range(start, prev + 1))))
                out.append((f, ls[start][0], ls[prev + WINDOW - 1][0] - ls[start][0] + 1, others))
                start = i if i is not None else start
            prev = i if i is not None else prev
    return out


def analyse(ctx: Ctx) -> Result:
    items: list[Item] = []
    cplx: list[int] = []
    pub_funcs = typed = documented = doc_total = n_files = skipped = 0
    lines_by_file: dict[str, list[tuple[int, str]]] = {}

    def add(title: str, sev: str, path: str, line: int | None, detail: str = "") -> None:
        items.append(Item(title=title, severity=sev, path=path, line=line, detail=detail))

    for p in _py_files(ctx.repo):
        rel = p.relative_to(ctx.repo).as_posix()
        try:
            if p.stat().st_size > MAX_BYTES:
                skipped += 1
                continue
            src = p.read_text(encoding="utf-8")
            tree = ast.parse(src)
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
            skipped += 1
            continue
        n_files += 1
        text_lines = src.splitlines()
        if len(text_lines) > 500:
            add(f"Large file ({len(text_lines)} lines)", "low", rel, 1, "Files over 500 lines could be hard to navigate.")
        lines_by_file[rel] = [(i, " ".join(s.split())) for i, s in enumerate(text_lines, 1)
                              if s.strip() and not s.strip().startswith("#")]
        if tree.body:
            doc_total += 1
            documented += ast.get_docstring(tree) is not None
        if p.name != "__init__.py":
            for name, line in _unused_imports(tree):
                add(f"Unused import {name}", "low", rel, line, "Looks unused in this file; may be a re-export.")

        def visit(body: list[ast.stmt], public: bool, rel: str) -> None:
            nonlocal pub_funcs, typed, documented, doc_total
            for n in body:
                if isinstance(n, ast.ClassDef):
                    pub = public and not n.name.startswith("_")
                    if pub:
                        doc_total += 1
                        documented += ast.get_docstring(n) is not None
                    visit(n.body, pub, rel)
                elif isinstance(n, FUNCS):
                    pub = public and not n.name.startswith("_")
                    if pub:
                        pub_funcs += 1
                        doc_total += 1
                        documented += ast.get_docstring(n) is not None
                        typed += n.returns is not None and all(a.annotation for a in _params(n))
                    check_fn(n, rel)

        def check_fn(n: ast.FunctionDef | ast.AsyncFunctionDef, rel: str) -> None:
            c = _complexity(n)
            cplx.append(c)
            if c > 10:
                add(f"Complex function {n.name} (complexity {c})", "high" if c > 20 else "medium", rel, n.lineno,
                    "Many branches could make this hard to test and change.")
            size = (n.end_lineno or n.lineno) - n.lineno + 1
            if size > 60:
                add(f"Long function {n.name} ({size} lines)", "low", rel, n.lineno)
            if len(_params(n)) > 6:
                add(f"Many parameters in {n.name} ({len(_params(n))})", "low", rel, n.lineno)
            for name, line in _unused_locals(n):
                add(f"Unused variable {name} in {n.name}", "low", rel, line, "Assigned but never read.")

        visit(tree.body, True, rel)

    by_path = {n.path: n.module for n in ctx.graph.nodes}
    adj: dict[str, set[str]] = {p: set() for p in by_path}
    for e in ctx.graph.edges:
        if not e.external and e.source in adj and e.target in by_path:
            adj[e.source].add(e.target)
    cycles = _sccs(adj)
    for comp in cycles:
        mods = [by_path[p] for p in comp]
        add(f"Import cycle among {len(comp)} modules", "medium", comp[0], None, "Modules: " + ", ".join(mods))
    for src_path, tg in adj.items():
        if len(tg) > 15:
            add(f"High coupling: {by_path[src_path]} imports {len(tg)} internal modules", "low", src_path, None)

    dups = _dup_blocks(lines_by_file)
    for f, line, count, others in dups:
        add(f"Duplicated block ({count} lines)", "low", f, line, "Also appears in: " + ", ".join(others[:5]))

    items.sort(key=lambda i: SEV[i.severity])
    total = len(items)
    n_fn = len(cplx)
    metrics: dict[str, int | float | str] = {
        "files": n_files, "functions": n_fn,
        "avg_complexity": round(sum(cplx) / n_fn, 2) if n_fn else 0,
        "max_complexity": max(cplx, default=0),
        "typed_pct": round(100 * typed / pub_funcs, 1) if pub_funcs else 100.0,
        "documented_pct": round(100 * documented / doc_total, 1) if doc_total else 100.0,
        "duplicate_blocks": len(dups), "cycles": len(cycles), "files_skipped": skipped,
    }
    summary = f"{n_files} Python files, {n_fn} functions, {total} possible issues"
    if total > MAX_ITEMS:
        summary += f" (showing the {MAX_ITEMS} most severe)"
    return Result(title=TITLE, label=STATIC, summary=summary, metrics=metrics, items=items[:MAX_ITEMS])
