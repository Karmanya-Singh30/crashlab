# CRASHLAB UI plan (T12) — for approval before any frontend code

Page type: **dashboard + list/detail (split pane)**. One job: "I imported a repo; show me what to fix first, and prove each finding with the source line."
Not building: landing page, hero, marketing copy, health score, charts for their own sake.

## References (structure and flow only; no look copied)
Fetched as docs/search results, not screenshotted by me; open the links to judge. Supahero/CTA Gallery are for landing heroes, so I skip them: there is no landing in the MVP.
| Ref | Take | Why it fits |
|---|---|---|
| Semgrep AppSec Platform findings view (docs.semgrep.dev/semgrep-code/findings) | Filter bar (severity, confidence, source, status) over a dense table; row click opens detail | Same data shape: multi-rule findings with confidence |
| GitHub code scanning alerts | Alert detail = message, then the code snippet with the flagged line highlighted, then "how to fix" | Best-known "evidence with source" pattern; familiar (Jakob's law) |
| Snyk Code manage-vulnerabilities (docs.snyk.io) | Data-flow/"why flagged" shown beside the code; remediation with example | Our Remediation + alternatives panel |
| Linear issue list | Keyboard-first list, j/k, compact rows, split detail pane | Speed and density for a triage tool |

## Screens (MVP)
1. **Import** — three tabs (ZIP, GitHub URL, local folder), one primary button, limits stated under the field. After submit: a run page with real scanner progress per tool (queued / running / done / failed + reason).
2. **Overview** — repo facts (languages, framework, files, lockfile status), counts by severity, and the top 10 prioritised findings. No score. A line states what was NOT scanned (e.g. "requirements.txt has no lockfile: dependency CVEs not scanned").
3. **Security Centre** — table: severity, title, file:line, category (CWE), found-by (chips: semgrep, bandit…), confidence. Filters: severity, source, category, "found by 2+ tools". Sort default = priority.
4. **Finding Inspector** (right pane / own route) — evidence block: source excerpt with the flagged line highlighted; each detection source's own rule id + message listed separately (this is how dedup is auditable); impact, remediation, alternatives with trade-offs; verification status. Secret findings show type + location only, never the value.

## Visual direction
- Product UI: Inter (or Geist) + a monospace for code. Tabular numerals right-aligned in tables.
- One accent colour; neutral near-white and near-black themes (no cream/beige). Severity colour used only on the severity marker, with a text label (not colour alone).
- 4px spacing scale; flat surfaces, hairline borders, no glow, no cards-for-everything; the table is a table.
- Keyboard: j/k move, Enter opens, Esc closes, / focuses filter. Visible focus rings. Responsive down to 375px (inspector becomes full-screen route).
- Empty/zero states say what happened and what to do ("0 findings from Gitleaks: no secrets matched, 41 files scanned").

## Slop check (20-item ban list) — planned compliance
No arrows on buttons, dot-separated taglines, eyebrow labels, cream backgrounds, italic headline word, sparkles, numbered sections, pulsing dots, glows, Instrument fonts, coloured left borders, 3-icon-card rows, pills over headings, "quiet"/"real", made-up stats, scroll fade-ins, dithering. Stats on screen come only from the run's data.

## Build/verify
impeccable skill builds it; then vectorlab ux-audit, the "Final check" in ui-taste-rules.md, and a playwright run on a real imported repo with screenshots at 1280 and 375.

## Decision needed
Approve this plan, or say what to change (e.g. dark-only, different references). Frontend (T13) starts after T11 anyway; this just unblocks it.
