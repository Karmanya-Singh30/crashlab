"""Compare two runs. Findings match on (file, category, rule of first evidence), so line shifts do not break a match."""
from __future__ import annotations

from pydantic import BaseModel

from crashlab.findings import Finding

SEVS = ("critical", "high", "medium", "low", "info")


class MetricDelta(BaseModel):
    engine: str
    metric: str
    before: float
    after: float
    delta: float


class CompareResult(BaseModel):
    fixed: list[Finding] = []
    new: list[Finding] = []
    unchanged: list[Finding] = []
    severity_before: dict[str, int] = {}
    severity_after: dict[str, int] = {}
    metric_deltas: list[MetricDelta] = []
    verdict: str = ""
    caveats: list[str] = []


def _key(f: Finding) -> tuple[str, str, str]:
    return (f.file, f.category, f.evidence[0].rule_id)


def _counts(fs: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in fs if f.severity.value == s) for s in SEVS}


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def compare(before_findings: list[Finding], after_findings: list[Finding],
            before_analyses: dict[str, dict], after_analyses: dict[str, dict],
            before_errors: dict[str, str] | None = None, after_errors: dict[str, str] | None = None) -> CompareResult:
    # Duplicate keys are matched one-to-one so a second identical finding still counts as new or fixed.
    pool: dict[tuple, list[Finding]] = {}
    for f in before_findings:
        pool.setdefault(_key(f), []).append(f)
    new, unchanged = [], []
    for f in after_findings:
        (unchanged if pool.get(_key(f)) and pool[_key(f)].pop() else new).append(f)
    fixed = [f for fs in pool.values() for f in fs]
    sb, sa = _counts(before_findings), _counts(after_findings)
    deltas = []
    for eng in sorted(set(before_analyses) & set(after_analyses)):
        mb, ma = before_analyses[eng].get("metrics", {}), after_analyses[eng].get("metrics", {})
        for m in sorted(set(mb) & set(ma)):
            if _num(mb[m]) and _num(ma[m]) and mb[m] != ma[m]:
                deltas.append(MetricDelta(engine=eng, metric=m, before=mb[m], after=ma[m], delta=ma[m] - mb[m]))
    caveats = [f"{eng} failed in the {side} run only: its findings may be wrongly counted as {what}."
               for side, a, b, what in (("after", after_errors, before_errors, "fixed"), ("before", before_errors, after_errors, "new"))
               for eng in sorted(set(a or {}) - set(b or {}))]
    return CompareResult(caveats=caveats, fixed=fixed, new=new, unchanged=unchanged, severity_before=sb, severity_after=sa,
                         metric_deltas=deltas, verdict=_verdict(sb, sa, len(fixed), len(new)))


def _verdict(sb: dict[str, int], sa: dict[str, int], nfixed: int, nnew: int) -> str:
    hb, ha = sb["critical"] + sb["high"], sa["critical"] + sa["high"]
    if hb == ha == 0 and nfixed == nnew == 0:
        return "no change in findings"
    head = ("fewer high-severity findings" if ha < hb else "more high-severity findings" if ha > hb
            else "same number of high-severity findings")
    tail = f"{nfixed} fixed, {nnew} new (static findings; not a measure of correctness)"
    return f"{head} ({hb} -> {ha}); {tail}"
