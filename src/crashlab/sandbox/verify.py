"""Measured What-If, Fix Arena and regression-test templates, on top of the L1 sandbox.

Every run happens in a fresh temp COPY of the repo, through an injectable runner (default: Docker `run_tests`).
Nothing is written to the original repo. No LLM output is trusted here: candidates are supplied by the caller.
"""
from __future__ import annotations

import ast
import difflib
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from crashlab.engines import MEASURED
from crashlab.findings import Finding
from crashlab.graph import build_graph
from crashlab.graph.whatif import (
    Change,
    DeleteFile,
    RemoveDependency,
    WhatIfResult,
    what_if,
)
from crashlab.sandbox.runner import SandboxResult, _copy_repo, run_tests

Runner = Callable[[Path], SandboxResult]
MAX_CANDIDATES = 8
MAX_EDIT_BYTES = 200 * 1024
TEMPLATE_LABEL = "template: review before committing"
NOT_GREEN = "baseline not green: measured comparison not meaningful"


def _rel(v: str) -> str:
    v = v.replace("\\", "/")
    if not v or v.startswith("/") or (len(v) > 1 and v[1] == ":") or ".." in v.split("/") or "\x00" in v:
        raise ValueError("path must be repo-relative")
    return v


def _inside(copy: Path, rel: str) -> Path:
    """Never trust a path from the request: relative, no .., and the resolved target stays inside the copy."""
    p = (copy / _rel(rel)).resolve()
    if not p.is_relative_to(copy.resolve()):
        raise ValueError("path escapes the repo copy")
    return p


class _Temp:
    """Temp copy of the repo; always cleaned."""

    def __init__(self, repo: Path):
        self.repo, self.path = Path(repo), Path(tempfile.mkdtemp(prefix="crashlab-verify-"))

    def __enter__(self) -> Path:
        try:
            _copy_repo(self.repo, self.path)
        except BaseException:
            self.__exit__()
            raise
        return self.path

    def __exit__(self, *_) -> None:
        shutil.rmtree(self.path, ignore_errors=True)


def _bad(r: SandboxResult) -> int:
    return r.failed + r.errors


# ---------- verified What-If ----------

class VerifiedResult(BaseModel):
    label: str = MEASURED
    kind: str
    verdict: str
    baseline: SandboxResult
    after: SandboxResult | None = None  # None when the baseline was not green
    newly_failing: int = 0  # new failed+errored tests; pytest runs with -x, so this is a lower bound
    prediction: WhatIfResult | None = None  # static prediction for the same change, for 'predicted vs measured'
    prediction_matched: bool | None = None
    notes: list[str] = []


def _strip_imports(text: str, name: str) -> str | None:
    """Replace import statements of top-level `name` by `pass` (or the remaining aliases). None = no change."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    lines, edits = text.split("\n"), []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import) and any(a.name.split(".")[0] == name for a in n.names):
            keep = [a for a in n.names if a.name.split(".")[0] != name]
            new = ast.unparse(ast.Import(names=keep)) if keep else "pass"
        elif isinstance(n, ast.ImportFrom) and n.level == 0 and (n.module or "").split(".")[0] == name:
            new = "pass"
        else:
            continue
        edits.append((n.lineno, n.end_lineno or n.lineno, n.col_offset, new))
    for a, b, col, new in sorted(edits, reverse=True):  # bottom-up keeps line numbers valid
        lines[a - 1:b] = [lines[a - 1][:col] + new]  # shortcut: `a; import x` one-liners lose the tail
    return "\n".join(lines) if edits else None


def _apply(copy: Path, change: Change) -> list[str]:
    if isinstance(change, DeleteFile):
        target = _inside(copy, change.path)
        if not target.is_file():
            raise LookupError("file not found in repo copy")
        target.unlink()
        return [change.path]
    if isinstance(change, RemoveDependency):
        touched = []
        for p in copy.rglob("*.py"):
            if p.is_symlink() or not p.is_file():
                continue
            new = _strip_imports(p.read_text("utf-8", "replace"), change.name)
            if new is not None:
                p.write_text(new, "utf-8")
                touched.append(p.relative_to(copy).as_posix())
        return touched
    raise ValueError(f"unsupported for measured verification: {change.kind} (supported: delete_file, remove_dependency)")


def _matched(pred: WhatIfResult, after: SandboxResult, newly: int) -> bool:
    predicted = set(pred.changed) | set(pred.direct) | set(pred.possible) | set(pred.transitive)
    if newly == 0:
        return not (predicted - set(pred.changed))  # predicted no importers and none broke
    out = after.stdout_tail + after.stderr_tail
    return any(p in out or Path(p).name in out for p in predicted)  # shortcut: tails are 4 KB, naive name match


def verified_what_if(repo: Path, change: Change, runner: Runner = run_tests,
                     findings: list[Finding] | None = None) -> VerifiedResult:
    if not isinstance(change, (DeleteFile, RemoveDependency)):
        raise ValueError(f"unsupported for measured verification: {change.kind} (supported: delete_file, remove_dependency)")  # noqa: TRY004 (API maps ValueError to 422)
    pred = what_if(build_graph(Path(repo)), findings or [], change)  # static parse only; raises Lookup/ValueError
    with _Temp(repo) as base_copy:
        baseline = runner(base_copy)
    if not baseline.ok:
        return VerifiedResult(kind=change.kind, verdict=NOT_GREEN, baseline=baseline, prediction=pred,
                              notes=["dependencies are not installed in the sandbox, so many repos cannot reach green"])
    with _Temp(repo) as copy:
        touched = _apply(copy, change)
        after = runner(copy)
    newly = max(0, _bad(after) - _bad(baseline))
    ok = after.ok and newly == 0
    return VerifiedResult(
        kind=change.kind, baseline=baseline, after=after, newly_failing=newly, prediction=pred,
        prediction_matched=_matched(pred, after, newly),
        verdict="no tests broke" if ok else f"{newly} newly failing/erroring test(s)" if newly else "tests did not pass after the change",
        notes=[f"files touched in the copy: {', '.join(touched) or 'none'}", "pytest runs with -x: counts are a lower bound"])


# ---------- Fix Arena ----------

class Edit(BaseModel):
    path: str
    new_content: str

    @field_validator("path")
    @classmethod
    def _p(cls, v: str) -> str:
        return _rel(v)

    @field_validator("new_content")
    @classmethod
    def _size(cls, v: str) -> str:
        if len(v.encode("utf-8")) > MAX_EDIT_BYTES:
            raise ValueError("edit larger than 200 KB")
        return v


class Candidate(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=2000)
    edits: list[Edit] = Field(min_length=1, max_length=50)


class CandidateResult(BaseModel):
    id: str
    description: str
    result: SandboxResult
    new_failures: int
    regressed: bool  # fewer tests pass than at baseline
    diff_lines: int
    rank: int
    reasons: list[str]


class ArenaResult(BaseModel):
    label: str = MEASURED
    baseline: SandboxResult
    candidates: list[CandidateResult]  # best first
    notes: list[str] = []


def _write(copy: Path, c: Candidate) -> int:
    diff = 0
    for e in c.edits:
        p = _inside(copy, e.path)
        if p.is_symlink() or p.is_dir():
            raise ValueError(f"cannot edit {e.path}")
        old = p.read_text("utf-8", "replace").splitlines() if p.is_file() else []
        diff += sum(1 for d in difflib.ndiff(old, e.new_content.splitlines()) if d[0] in "+-")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(e.new_content, "utf-8")
    return diff


def fix_arena(repo: Path, candidates: list[Candidate], runner: Runner = run_tests) -> ArenaResult:
    if not 1 <= len(candidates) <= MAX_CANDIDATES:
        raise ValueError(f"between 1 and {MAX_CANDIDATES} candidates")
    if len({c.id for c in candidates}) != len(candidates):
        raise ValueError("candidate ids must be unique")
    with _Temp(repo) as base_copy:
        baseline = runner(base_copy)
    rows = []
    for c in candidates:
        with _Temp(repo) as copy:
            diff = _write(copy, c)
            r = runner(copy)
        new = max(0, _bad(r) - _bad(baseline))
        regressed = r.passed < baseline.passed
        reasons = ["tests pass count dropped vs baseline" if regressed else "tests pass count not below baseline",
                   f"{new} new failing/erroring", f"{diff} changed line(s)"]
        rows.append(CandidateResult(id=c.id, description=c.description, result=r, new_failures=new,
                                     regressed=regressed, diff_lines=diff, rank=0, reasons=reasons))
    rows.sort(key=lambda x: (x.regressed, x.new_failures, x.diff_lines))
    for i, x in enumerate(rows, 1):
        x.rank = i
    return ArenaResult(baseline=baseline, candidates=rows,
                       notes=[] if baseline.ok else [NOT_GREEN])


# ---------- regression-test templates ----------

class GeneratedTest(BaseModel):
    label: Literal["template: review before committing"] = TEMPLATE_LABEL
    finding_id: str
    file: str
    pattern: str  # the regex the test forbids; never a secret value
    code: str


_TOKENS = [  # (needle in flagged line/rule text, forbidden regex)
    (r"shell\s*=\s*True", r"shell\s*=\s*True"),
    (r"\beval\(", r"\beval\("),
    (r"\bexec\(", r"\bexec\("),
    (r"yaml\.load\(", r"yaml\.load\((?!.*Loader\s*=\s*(?:yaml\.)?SafeLoader)"),
    (r"pickle\.loads?\(", r"pickle\.loads?\("),
    (r"\b(?:hashlib\.)?md5\(", r"\bmd5\("),
    (r"\b(?:hashlib\.)?sha1\(", r"\bsha1\("),
    (r"verify\s*=\s*False", r"verify\s*=\s*False"),
    (r"os\.system\(", r"os\.system\("),
]
_SECRETISH = re.compile(r"(?i)secret|hardcoded|password|api[_-]?key|token|credential")
_ASSIGN = re.compile(r"""^\s*([A-Za-z_]\w*)\s*=\s*["'][^"']+["']""")


def _derive(line: str, meta: str) -> str | None:
    for needle, forbidden in _TOKENS:
        if re.search(needle, line):
            return forbidden
    if _SECRETISH.search(meta):
        m = _ASSIGN.match(line)
        if m and m.group(1).isidentifier():  # the variable NAME only; the literal is never copied
            return rf"(?m)^\s*{m.group(1)}\s*=\s*[\"'][^\"']+[\"']"
    return None


def _flagged_line(f: Finding, source: str | None) -> str | None:
    ex = f.excerpt
    if ex is not None and 0 <= f.line - ex.start < len(ex.lines):
        return ex.lines[f.line - ex.start]
    if source is not None:
        lines = source.splitlines()
        if 0 < f.line <= len(lines):
            return lines[f.line - 1]
    return None


def regression_test_for(finding: Finding, source: str | None = None) -> GeneratedTest | None:
    line = _flagged_line(finding, source)
    if line is None:
        return None
    meta = " ".join([finding.category, *(e.rule_id for e in finding.evidence)])
    pattern = _derive(line, meta)
    if pattern is None:
        return None
    safe = re.sub(r"\W", "_", finding.id)[:60] or "finding"
    code = (
        f"# {TEMPLATE_LABEL}\n"
        "import re\nfrom pathlib import Path\n\n"
        "ROOT = Path(__file__).resolve().parent.parent  # adjust to your repo root\n\n\n"
        f"def test_{safe}_pattern_absent():\n"
        f"    text = (ROOT / {finding.file!r}).read_text(encoding='utf-8', errors='replace')\n"
        f"    assert not re.search({pattern!r}, text), {('flagged pattern is back in ' + finding.file)!r}\n"
    )
    return GeneratedTest(finding_id=finding.id, file=finding.file, pattern=pattern, code=code)
