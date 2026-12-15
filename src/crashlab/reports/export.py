"""Markdown report. No secret values and no code excerpts."""
from __future__ import annotations

from crashlab.findings import Finding
from crashlab.reports.compare import SEVS
from crashlab.reports.roadmap import RoadmapStep

TOP = 10


def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def portfolio_markdown(repo_label: str, run_id: str, findings: list[Finding], analyses: dict[str, dict],
                       roadmap_steps: list[RoadmapStep], scanner_errors: dict[str, str] | None = None) -> str:
    out = [f"# Crashlab report: {repo_label}", "", f"Run `{run_id}`. {len(findings)} findings.", "",
           "## Severity", "", "| Severity | Count |", "|---|---|"]
    out += [f"| {s} | {sum(1 for f in findings if f.severity.value == s)} |" for s in SEVS]
    out += ["", "## Top findings", ""]
    rank = {s: i for i, s in enumerate(SEVS)}
    for f in sorted(findings, key=lambda f: (rank[f.severity.value], f.file, f.line))[:TOP]:
        cwe = f" ({', '.join(f.cwe)})" if f.cwe else ""
        out.append(f"- **{f.severity.value}** `{f.file}:{f.line}` {_cell(f.category or f.evidence[0].rule_id)}{cwe}"
                   f" [{f.verification.value}]" + (f": {_cell(f.remediation)}" if f.remediation else ""))
    if not findings:
        out.append("No findings." if not scanner_errors else "No findings reported, but some scanners failed (see below).")
    if scanner_errors:
        out += ["", "## Scanner errors", ""] + [f"- **{k}**: {_cell(v)}" for k, v in sorted(scanner_errors.items())]
    out += ["", "## Analyses", ""]
    for eng in sorted(analyses):
        a = analyses[eng]
        out.append(f"### {a.get('title') or eng}")
        out.append(f"*{a.get('label', '')}*")
        out.append("")
        out.append(a.get("error") and f"Engine error: {_cell(a['error'])}" or a.get("summary", ""))
        out.append("")
    out += ["## Roadmap", ""]
    out += [f"{s.order}. **{s.title}** (effort {s.effort}): {_cell(s.why)} Impact: {_cell(s.impact)}"
            + (f" Files: {', '.join(f'`{r}`' for r in s.refs[:5])}" if s.refs else "") for s in roadmap_steps]
    if not roadmap_steps:
        out.append("No steps.")
    out += ["", "## Limits", "",
            "- Static results are predicted from the code as written; nothing was run unless an analysis is labelled measured.",
            "- Scanner findings are unverified unless marked confirmed. Secret values and code excerpts are not included.",
            "- Counts are not a quality score."]
    return "\n".join(out) + "\n"
