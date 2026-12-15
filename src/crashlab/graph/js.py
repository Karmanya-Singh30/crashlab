"""Static JS/TS import graph: regex extraction of import/export-from/require/dynamic import. Nothing is run.

shortcut: regex not a parser; upgrade to tree-sitter when needed. Imports inside comments or strings are matched,
tsconfig/package.json path aliases ('@/x', '#x') are ignored, and only string-literal specifiers are seen.
"""
from __future__ import annotations

import posixpath
import re
from pathlib import Path, PurePosixPath

from crashlab.graph.core import Edge, Node
from crashlab.inventory.core import MAX_PARSE_BYTES

_TRY = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
BUILTINS = frozenset(["assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto", "dgram", "dns", "domain", "events", "fs", "http", "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process", "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys", "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib"])

_Q = r"""['"]([^'"\n]+)['"]"""
_FROM = re.compile(rf"""\b(?:import|export)\s+([^'";]*?)\s*\bfrom\s*{_Q}""")
_SIDE = re.compile(rf"""\bimport\s*{_Q}""")
_CALL = re.compile(rf"""\b(?:require|import)\s*\(\s*{_Q}\s*\)""")
_DEFS = re.compile(r"\bexport\s+(?:declare\s+)?(?:async\s+)?(?:function\*?|class|const|let|var|interface|type|enum)\s+(\w+)")
_DEFAULT = re.compile(r"\bexport\s+default\b")
_PKG = re.compile(r"(@[\w.-]+/[\w.-]+|[A-Za-z0-9_][\w.-]*)")


def _names(clause: str) -> list[str]:
    out: set[str] = set()
    if "*" in clause:
        out.add("*")
    if m := re.search(r"\{([^}]*)\}", clause):
        out |= {re.sub(r"^type\s+(?=\w+(\s|$))", "", p.strip()).split()[0] for p in m.group(1).split(",") if p.strip()}
    head = re.sub(r"^type\s+", "", clause.split("{")[0].split("*")[0].strip().rstrip(",").strip())
    if head:
        out.add("default")
    return sorted(out) or ["*"]


def _resolve(src: str, spec: str, files: set[str]) -> str | None:
    base = posixpath.normpath(posixpath.join(PurePosixPath(src).parent.as_posix(), spec))
    if base.startswith(".."):
        return None
    stem = re.sub(r"\.(?:m|c)?jsx?$", "", base)  # TS ESM writes './a.js' for a.ts
    cands = [base, *(base + e for e in _TRY), *(stem + e for e in _TRY), *(f"{base}/index{e}" for e in _TRY)]
    return next((c for c in cands if c in files), None)


def _package(spec: str) -> str | None:
    if spec.startswith(("node:", "/", ".")):
        return None
    m = _PKG.match(spec)
    return m.group(1) if m and m.group(1) not in BUILTINS else None


def scan_js(root: Path, rels: list[str]) -> tuple[list[Node], list[Edge], set[str]]:
    files = set(rels)
    nodes: list[Node] = []
    edges: dict[tuple[str, str, bool], set[str]] = {}
    externals: set[str] = set()
    for rel in sorted(rels):
        node = Node(path=rel, module=str(PurePosixPath(rel).with_suffix("")).replace("\\", "/"))
        nodes.append(node)  # defines stays None when the file is not parsed
        try:
            if (root / rel).stat().st_size > MAX_PARSE_BYTES:
                continue
            text = (root / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        node.defines = sorted({*_DEFS.findall(text), *(["default"] if _DEFAULT.search(text) else [])})
        found = [(s, _names(c)) for c, s in _FROM.findall(text)]
        found += [(s, ["*"]) for s in _SIDE.findall(text) + _CALL.findall(text)]
        for spec, names in found:
            if spec.startswith("."):
                if (tgt := _resolve(rel, spec, files)) and tgt != rel:
                    edges.setdefault((rel, tgt, False), set()).update(names)
            elif pkg := _package(spec):
                externals.add(pkg)
                edges.setdefault((rel, pkg, True), set()).update(names)
    return nodes, [Edge(source=s, target=t, external=x, names=sorted(n)) for (s, t, x), n in sorted(edges.items())], externals
