"""Source excerpts for the Inspector. Taken at scan time, while the repo copy still exists.
Lines that a secret finding points at are redacted in every excerpt, including neighbours."""
from __future__ import annotations

from pathlib import Path

from crashlab.findings import Excerpt, Finding

CONTEXT = 5
REDACTED = "[secret value redacted]"


def _is_secret(f: Finding) -> bool:
    return f.category == "hardcoded-secret" or any(e.source == "gitleaks" for e in f.evidence)


def attach_excerpts(root: Path, findings: list[Finding]) -> list[Finding]:
    root = root.resolve()
    secret = {(f.file, n) for f in findings if _is_secret(f) for n in range(f.line, (f.end_line or f.line) + 1)}
    cache: dict[str, list[str] | None] = {}
    out = []
    for f in findings:
        if f.file not in cache:  # shortcut: caches whole files; fine for local use, stream by line if repos grow
            p = (root / f.file).resolve()
            cache[f.file] = p.read_text(errors="replace").splitlines() if p.is_file() and p.is_relative_to(root) else None
        lines = cache[f.file]
        if lines is None or f.line > len(lines):
            out.append(f)
            continue
        end = min(f.end_line or f.line, len(lines))
        lo, hi = max(1, f.line - CONTEXT), min(len(lines), end + CONTEXT)
        text = [REDACTED if (f.file, n) in secret else lines[n - 1] for n in range(lo, hi + 1)]
        out.append(f.model_copy(update={"excerpt": Excerpt(start=lo, lines=text, focus_start=f.line, focus_end=end)}))
    return out
