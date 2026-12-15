"""Cross-scanner dedup prototype. Strategies: naive (same file, lines near), cwe (same file, compatible
category, any line), full (same file, lines near AND compatible category)."""
from __future__ import annotations

from itertools import combinations

from crashlab.findings import Confidence, Finding, Severity

NEAR = 2
_SEV = list(Severity)
_CONF = list(Confidence)


def near(a: Finding, b: Finding, slack: int = NEAR) -> bool:
    ea, eb = a.end_line or a.line, b.end_line or b.line
    return a.line - slack <= eb and b.line - slack <= ea  # ranges overlap after widening by slack


def compatible(a: Finding, b: Finding) -> bool:
    if a.cwe and b.cwe:
        return bool(set(a.cwe) & set(b.cwe)) or (bool(a.category) and a.category == b.category)
    return bool(a.category) and a.category == b.category


STRATEGIES = {
    "naive": lambda a, b: near(a, b),
    "cwe": lambda a, b: compatible(a, b),
    "full": lambda a, b: near(a, b) and compatible(a, b),
}


def cross_pairs(findings: list[Finding], strategy: str) -> list[tuple[Finding, Finding]]:
    """Pairs from different scanners, same file (and same repo: caller passes one repo at a time)."""
    ok = STRATEGIES[strategy]
    return [(a, b) for a, b in combinations(findings, 2)
            if a.file == b.file and not set(a.detection_sources) & set(b.detection_sources) and ok(a, b)]


def merge(group: list[Finding]) -> Finding:
    """Severity = max of sources. Confidence = max of sources, +1 level when >=2 scanners agree."""
    first = group[0]
    evidence = [e for f in group for e in f.evidence]
    sources = {e.source for e in evidence}
    conf = max(_CONF.index(f.confidence) for f in group)
    conf = min(conf + (len(sources) > 1), len(_CONF) - 1)
    return first.model_copy(update={
        "id": min(f.id for f in group),
        "severity": max((f.severity for f in group), key=_SEV.index),
        "confidence": _CONF[conf],
        "line": min(f.line for f in group),
        "end_line": max(f.end_line or f.line for f in group),
        "category": next((f.category for f in group if f.category), ""),
        "cwe": sorted({c for f in group for c in f.cwe}),
        "evidence": evidence,
    })


def dedup(findings: list[Finding], strategy: str = "full") -> list[Finding]:
    parent = {f.id: f.id for f in findings}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in cross_pairs(findings, strategy):
        parent[find(a.id)] = find(b.id)
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(find(f.id), []).append(f)
    return [merge(g) if len(g) > 1 else g[0] for g in groups.values()]
