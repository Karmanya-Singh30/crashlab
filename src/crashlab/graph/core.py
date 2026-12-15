"""Static Python import graph: nodes are .py files, edges are imports. ast only; nothing is imported or run."""
from __future__ import annotations

import ast
import os
import re
import sys
from pathlib import Path, PurePosixPath

from pydantic import BaseModel

from crashlab.inventory.core import MAX_PARSE_BYTES, VENDORED, EntryPoint, _scan_py

STDLIB = frozenset(sys.stdlib_module_names)
JS_EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


class Node(BaseModel):
    path: str  # repo-relative posix path; the node key
    module: str  # dotted name; a file outside any package is named by its stem
    package: bool = False
    defines: list[str] | None = None  # top-level def/class names; None = file not parsed
    bases: dict[str, list[str]] = {}  # top-level class -> base class names (last attribute only)


class Edge(BaseModel):
    source: str  # repo-relative path
    target: str  # repo-relative path when internal, else the top-level import name
    external: bool = False
    names: list[str] = []  # imported names; "*" = whole-module import


class Graph(BaseModel):
    nodes: list[Node] = []
    edges: list[Edge] = []
    stdlib: list[str] = []
    external: list[str] = []  # third-party top-level names; no mapping to distribution names
    entry_points: list[EntryPoint] = []
    ambiguous: list[str] = []  # module names claimed by several files; edges go to every candidate
    skipped: list[str] = []  # files not parsed (oversize, syntax error, unreadable)
    unresolved: list[str] = []  # files with a relative import that climbs past the top of the tree
    refs: dict[str, list[str]] = {}  # .py path -> non-Python files (Dockerfile, CI, Makefile, scripts) that name it


def _module(rel: str, pkgdirs: set[tuple[str, ...]]) -> tuple[str, bool]:
    p = PurePosixPath(rel)
    dirs = p.parent.parts
    s = len(dirs)
    while s > 0 and dirs[:s] in pkgdirs:  # keep only the trailing run of directories that are packages
        s -= 1
    is_pkg = p.name == "__init__.py"
    return ".".join(dirs[s:] if is_pkg else (*dirs[s:], p.stem)), is_pkg


def _rel_base(mod: str, is_pkg: bool, level: int, name: str | None) -> str | None:
    parts = mod.split(".") if mod else []
    pkg = parts if is_pkg else parts[:-1]
    if level - 1 > len(pkg):
        return None
    return ".".join([*pkg[: len(pkg) - (level - 1)], *([name] if name else [])])


def _internal(name: str, modules: dict[str, list[str]]) -> list[str]:
    parts = name.split(".")
    for i in range(len(parts), 0, -1):  # longest internal prefix wins: import a.b.c -> a.b.c, else a.b, else a
        if hit := modules.get(".".join(parts[:i])):
            return hit
    return []


TEXT_NAMES = ("dockerfile", "makefile", "procfile", "justfile")
TEXT_EXTS = (".yml", ".yaml", ".sh", ".toml", ".cfg", ".ini", ".cmd", ".bat", ".ps1", ".txt", ".json")
MAX_TEXT_FILES, MAX_TEXT_BYTES = 500, 200_000
_PYREF = re.compile(r"[\w./\\-]+\.py\b")


def _is_text_ref(fn: str) -> bool:
    low = fn.lower()
    return low.startswith(TEXT_NAMES) or low.endswith(TEXT_EXTS)


def build_graph(root: Path) -> Graph:
    rels: list[str] = []
    texts: list[str] = []
    jsrels: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        dirnames[:] = sorted(dn for dn in dirnames
                             if dn not in VENDORED and not dn.endswith(".egg-info") and not (d / dn).is_symlink())
        rels += [(d / fn).relative_to(root).as_posix() for fn in filenames
                 if fn.endswith(".py") and not (d / fn).is_symlink()]
        jsrels += [(d / fn).relative_to(root).as_posix() for fn in filenames
                   if fn.endswith(JS_EXTS) and not (d / fn).is_symlink()]
        texts += [(d / fn).relative_to(root).as_posix() for fn in filenames
                  if _is_text_ref(fn) and not (d / fn).is_symlink()]
    rels.sort()
    pkgdirs = {PurePosixPath(r).parent.parts for r in rels if PurePosixPath(r).name == "__init__.py"}

    g = Graph()
    modules: dict[str, list[str]] = {}
    mods: dict[str, tuple[str, bool]] = {}
    by_path: dict[str, Node] = {}
    for rel in rels:
        mod, pkg = _module(rel, pkgdirs)
        if mod:  # the root __init__.py has no name and is not a node
            mods[rel] = (mod, pkg)
            modules.setdefault(mod, []).append(rel)
            full = ".".join(PurePosixPath(rel).with_suffix("").parts).removesuffix(".__init__")
            if full != mod:  # file under a dir without __init__.py: `import ns.a` names it by full path
                modules.setdefault(full, []).append(rel)
            by_path[rel] = Node(path=rel, module=mod, package=pkg)
            g.nodes.append(by_path[rel])
        else:
            g.skipped.append(rel)  # the root __init__.py has no module name, so its imports are not tracked
    g.ambiguous = sorted(m for m, paths in modules.items() if len(paths) > 1)

    edges: dict[tuple[str, str, bool], set[str]] = {}
    stdlib: set[str] = set()
    external: set[str] = set()
    unresolved: set[str] = set()

    def add(src: str, name: str, names: list[str], relative: bool) -> None:
        if not name:  # `from . import x` at the top of the tree: x is handled as a submodule
            return
        hit = _internal(name, modules)
        if hit:
            for tgt in hit:
                if tgt != src:
                    edges.setdefault((src, tgt, False), set()).update(names)
        elif relative:
            unresolved.add(src)
        else:
            top = name.split(".")[0]
            (stdlib if top in STDLIB else external).add(top)
            edges.setdefault((src, top, True), set()).update(names)

    for rel in sorted(mods):
        mod, pkg = mods[rel]
        p = root / rel
        try:
            if p.stat().st_size > MAX_PARSE_BYTES:
                raise ValueError("too large to parse")
            tree = ast.parse(p.read_bytes(), filename=rel)
        except (SyntaxError, ValueError, RecursionError, MemoryError, OSError):
            g.skipped.append(rel)  # one bad file never fails the graph
            continue
        by_path[rel].defines = sorted(
            n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
        by_path[rel].bases = {c.name: sorted({b.id if isinstance(b, ast.Name) else b.attr for b in c.bases
                                              if isinstance(b, (ast.Name, ast.Attribute))})
                              for c in tree.body if isinstance(c, ast.ClassDef)}
        _scan_py(tree, rel, set(), g.entry_points)
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    add(rel, a.name, ["*"], False)
            elif isinstance(n, ast.ImportFrom):
                base = _rel_base(mod, pkg, n.level, n.module) if n.level else (n.module or "")
                if base is None:
                    unresolved.add(rel)
                    continue
                names = [a.name for a in n.names]
                add(rel, base, names, n.level > 0)
                for nm in names:  # from pkg import submod: the submodule is the real dependency
                    sub = ".".join(x for x in (base, nm) if x)
                    if sub in modules:
                        add(rel, sub, ["*"], n.level > 0)

    if jsrels:  # JS/TS files join the same graph; Python-only repos take no part of this branch
        from crashlab.graph.js import (
            scan_js,  # deferred: js.py imports Node/Edge from this module
        )

        jnodes, jedges, jext = scan_js(root, sorted(jsrels))
        for n in jnodes:
            by_path[n.path] = n
            g.nodes.append(n)
            if n.defines is None:
                g.skipped.append(n.path)
        for e in jedges:
            edges.setdefault((e.source, e.target, e.external), set()).update(e.names)
        external |= jext

    refs: dict[str, set[str]] = {}
    for t in sorted(texts)[:MAX_TEXT_FILES]:
        try:
            if (root / t).stat().st_size > MAX_TEXT_BYTES:
                continue
            body = (root / t).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for tok in set(_PYREF.findall(body)):
            tok = tok.replace("\\", "/").lstrip("./")
            for path in by_path:
                if path == tok or path.endswith("/" + tok):
                    refs.setdefault(path, set()).add(t)
    g.refs = {k: sorted(v) for k, v in sorted(refs.items())}
    g.edges = [Edge(source=s, target=t, external=x, names=sorted(ns))
               for (s, t, x), ns in sorted(edges.items())]
    g.stdlib = sorted(stdlib)
    g.external = sorted(external)
    g.unresolved = sorted(unresolved)
    return g
