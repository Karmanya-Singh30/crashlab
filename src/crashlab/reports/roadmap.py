"""Rule-based improvement roadmap. Deterministic: the same inputs give the same steps."""
from __future__ import annotations

from pydantic import BaseModel

from crashlab.findings import Finding

MAX_STEPS = 15
_EFFORT = {"critical": "M", "high": "M", "medium": "S"}


class RoadmapStep(BaseModel):
    order: int
    title: str
    why: str
    effort: str  # S|M|L
    impact: str
    refs: list[str] = []


def _items(analyses: dict[str, dict], engines: tuple[str, ...]):
    for e in engines:
        for it in analyses.get(e, {}).get("items", []):
            yield e, it


def roadmap(findings: list[Finding], analyses: dict[str, dict]) -> list[RoadmapStep]:
    steps: list[tuple[str, str, str, str, list[str]]] = []  # title, why, effort, impact, refs
    for sev in ("critical", "high"):
        groups: dict[str, list[Finding]] = {}
        for f in findings:
            if f.severity.value == sev:
                groups.setdefault(f.category or "uncategorised", []).append(f)
        for cat in sorted(groups):
            fs = groups[cat]
            fix = next((f.remediation for f in fs if f.remediation), "")
            impact = next((f.impact for f in fs if f.impact), f"Removes {sev}-severity {cat} findings.")
            steps.append((f"Fix {len(fs)} {sev} {cat} finding{'s' * (len(fs) > 1)}",
                          fix or f"Scanners flagged {cat} at {sev} severity.",
                          "S" if len(fs) == 1 else "M", impact, sorted({f.file for f in fs})))
    cyc = [it for _, it in _items(analyses, ("architecture", "quality")) if "cycle" in it.get("title", "").lower()]
    if cyc:
        steps.append((f"Break {len(cyc)} dependency cycle{'s' * (len(cyc) > 1)}",
                      "Cycles make modules hard to change or test in isolation.", "L",
                      "Easier refactors and safer change propagation.", sorted({i["path"] for i in cyc if i.get("path")})))
    untested = [it for _, it in _items(analyses, ("testing",))
                if it.get("title", "").startswith("No test imports") and it.get("severity") in ("high", "medium")]
    if untested:
        steps.append((f"Add tests for {len(untested)} untested hot module{'s' * (len(untested) > 1)}",
                      "No test imports them, and they have findings or many dependents.", "M",
                      "Regressions in widely used code get caught.", sorted({i["path"] for i in untested if i.get("path")})))
    for _, it in _items(analyses, ("readiness",)):
        if it.get("title", "").startswith("MISSING"):
            steps.append((f"Add: {it['title'][len('MISSING:'):].strip()}", it.get("detail") or "Production readiness signal not found.",
                          "S", "Closes a production-readiness gap (observable signal only).", [it["path"]] if it.get("path") else []))
    cfg = [it for _, it in _items(analyses, ("config_security",)) if it.get("severity") in ("critical", "high", "medium")]
    for it in sorted(cfg, key=lambda i: (("critical", "high", "medium").index(i["severity"]), i.get("path", ""), i.get("title", ""))):
        steps.append((f"Config: {it['title']}", it.get("detail") or "Configuration weakness.", _EFFORT[it["severity"]],
                      f"Reduces {it['severity']}-severity configuration risk.", [it["path"]] if it.get("path") else []))
    return [RoadmapStep(order=i, title=t, why=w, effort=e, impact=im, refs=r)
            for i, (t, w, e, im, r) in enumerate(steps[:MAX_STEPS], 1)]
