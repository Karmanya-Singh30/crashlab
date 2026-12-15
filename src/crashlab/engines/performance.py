"""Performance (static) engine: patterns that could be slow, read from the AST. Predicted, not measured; nothing is run."""
from __future__ import annotations

import ast
import os
import re
from pathlib import Path, PurePosixPath

from crashlab.engines import STATIC, Ctx, Item, Result

TITLE = "Performance (static)"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000
MAX_ITEMS = 200
SEV = ("critical", "high", "medium", "low", "info")
BLOCKING = {"time.sleep": "high", "urllib.request.urlopen": "high", "sqlite3.connect": "medium", "open": "medium",
            "subprocess.run": "medium", "subprocess.call": "medium", "subprocess.check_output": "medium",
            "subprocess.check_call": "medium"}
DB_HINT = re.compile(r"objects|session|cursor|conn|db|collection|table|client", re.IGNORECASE)
# canonical import name -> distribution names that mean the same thing
HEAVY = {"pandas": (), "numpy": (), "torch": (), "tensorflow": (), "scipy": (), "matplotlib": (),
         "transformers": (), "selenium": (), "django": (),
         "sklearn": ("scikit-learn",), "cv2": ("opencv-python", "opencv-python-headless")}


def _dotted(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return f"{_dotted(n.value)}.{n.attr}"
    if isinstance(n, ast.Call):
        return _dotted(n.func)
    return "?"


class _Visitor(ast.NodeVisitor):
    def __init__(self, rel: str):
        self.rel = rel
        self.loops: list[tuple[str, int | None]] = []  # (iterable text, index into self.nested)
        self.funcs: list[bool] = []  # is each enclosing function async
        self.nested: list[dict | None] = []
        self.out: list[Item] = []
        self.seen: set[tuple[str, int]] = set()
        self.blocking = self.n1 = 0

    def _add(self, title, sev, line, detail):
        if (title, line) not in self.seen:
            self.seen.add((title, line))
            self.out.append(Item(title=title, severity=sev, path=self.rel, line=line, detail=detail))

    def _push(self, it: ast.AST | None, line: int):
        text = ast.unparse(it) if it is not None else "while"
        depth, entry = len(self.loops) + 1, None
        if depth >= 2:
            note = ""
            if any(t == text and t != "while" for t, _ in self.loops):
                note = " The inner iterable looks like the outer one, which often means comparing items with each other."
            entry = len(self.nested)
            self.nested.append({"depth": depth, "line": line, "note": note})
            parent = self.loops[-1][1]
            if parent is not None:  # report only the innermost loop of a nest
                self.nested[parent] = None
        self.loops.append((text, entry))

    def _func(self, node, is_async: bool):
        saved, self.loops = self.loops, []
        self.funcs.append(is_async)
        self.generic_visit(node)
        self.funcs.pop()
        self.loops = saved

    def visit_FunctionDef(self, node):
        self._func(node, False)

    def visit_AsyncFunctionDef(self, node):
        self._func(node, True)

    def visit_Lambda(self, node):
        self._func(node, False)

    def _loop(self, node, it):
        if it is not None:
            self.visit(it)
        self._push(it, node.lineno)
        for child in node.body + node.orelse:
            self.visit(child)
        if isinstance(node, ast.While):
            self.visit(node.test)
        self.loops.pop()

    def visit_For(self, node):
        self._loop(node, node.iter)

    visit_AsyncFor = visit_For

    def visit_While(self, node):
        self._loop(node, None)

    def _comp(self, node):
        for g in node.generators:
            self._push(g.iter, node.lineno)
        self.generic_visit(node)
        del self.loops[-len(node.generators):]

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = _comp

    def visit_AugAssign(self, node):
        v = node.value
        if self.loops and isinstance(node.op, ast.Add) and (
                isinstance(v, ast.JoinedStr) or (isinstance(v, ast.Constant) and isinstance(v.value, str))):
            self._add("String += in a loop", "low", node.lineno,
                      "Repeated string concatenation could be quadratic; collecting parts and joining once is usually cheaper.")
        self.generic_visit(node)

    def visit_Compare(self, node):
        if self.loops and any(isinstance(o, (ast.In, ast.NotIn)) for o in node.ops) and any(
                isinstance(c, ast.List) for c in node.comparators):
            self._add("Membership test on a list literal in a loop", "low", node.lineno,
                      "Each pass scans the list; a set literal would make the test constant time.")
        self.generic_visit(node)

    def visit_Call(self, node):
        name = _dotted(node.func)
        last = name.rsplit(".", 1)[-1]
        recv = name.rpartition(".")[0]
        if self.funcs and self.funcs[-1]:
            sev = "high" if name.startswith("requests.") else BLOCKING.get(name)
            if sev:
                self.blocking += 1
                self._add(f"Blocking call in async function: {name}", sev, node.lineno,
                          "This could block the event loop and stall other tasks; use an async client or run it in a thread.")
        if name == "re.compile" and (self.loops or self.funcs):
            self._add("re.compile inside " + ("a loop" if self.loops else "a function"), "low", node.lineno,
                      "The pattern could be compiled once at module level (re caches, but the lookup still costs).")
        if self.loops:
            n1 = recv and (last in ("execute", "query") or last.startswith("fetch")
                           or (DB_HINT.search(recv) and (last in ("get", "filter") or last.startswith(("find", "select")))))
            if n1:
                self.n1 += 1
                self._add(f"Query inside a loop: {name}", "medium", node.lineno,
                          "This looks like an N+1 pattern (one query per iteration); it could often be batched or joined.")
            elif last in ("read", "readlines") and recv:
                self._add("Whole-file read inside a loop", "low", node.lineno,
                          "Reading a whole file each iteration could be slow for large inputs.")
        self.generic_visit(node)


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


def _declared(repo: Path) -> dict[str, str]:
    """Heavy distributions named in requirements.txt / pyproject.toml, as canonical name -> file."""
    found: dict[str, str] = {}
    for fname in ("requirements.txt", "pyproject.toml"):
        try:
            text = (repo / fname).read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            continue
        for canon, aliases in HEAVY.items():
            if any(re.search(rf"(?<![\w.-]){re.escape(n)}(?![\w.-])", text) for n in (canon, *aliases)):
                found.setdefault(canon, fname)
    return found


def analyse(ctx: Ctx) -> Result:
    items: list[Item] = []
    files = skipped = nested = blocking = n1 = 0
    for p, rel in _walk(ctx.repo):
        if p.suffix != ".py":
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except (SyntaxError, ValueError, OSError):
            skipped += 1
            continue
        files += 1
        v = _Visitor(rel)
        v.visit(tree)
        for e in v.nested:
            if e:
                nested += 1
                sev = "low" if e["depth"] == 2 else "medium" if e["depth"] == 3 else "high"
                v.out.append(Item(title=f"Nested loops, depth {e['depth']}", severity=sev, path=rel, line=e["line"],
                                  detail="Work could grow multiplicatively with input size." + e["note"]))
        items += v.out
        blocking += v.blocking
        n1 += v.n1
    heavy = {n: "imported" for n in ctx.graph.external if n in HEAVY}
    for canon, src in _declared(ctx.repo).items():
        heavy.setdefault(canon, f"declared in {src}")
    for n, how in sorted(heavy.items()):
        items.append(Item(title=f"Heavy dependency: {n}", severity="info", path="",
                          detail=f"{how}; it could add noticeable import-time cost and memory at startup."))
    items.sort(key=lambda i: SEV.index(i.severity))
    total = len(items)
    summary = (f"Predicted from {files} Python files (static, nothing measured): {total} patterns that could be slow."
               + (f" Showing the {MAX_ITEMS} most severe." if total > MAX_ITEMS else ""))
    return Result(title=TITLE, label=STATIC, summary=summary, items=items[:MAX_ITEMS],
                  metrics={"files": files, "unparsed_files": skipped, "nested_loops": nested,
                           "blocking_in_async": blocking, "n_plus_one_suspects": n1, "heavy_deps": len(heavy)})
