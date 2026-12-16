# Changelog

## Unreleased
- Flow tab (replaces Pipeline): the scanned repo's imports as an animated diagram. Click a file or package, "Remove this", and the predicted break spreads along the imports (uses the existing what-if endpoint; nothing is run).

- `GET /setup` (scanner install state, first-run download state, Docker and sandbox availability) and a UI notice while setup runs or when the sandbox is off.
- README rewritten.
- First-run auto-download of gitleaks, osv-scanner and the Semgrep rules (set `CRASHLAB_AUTOFETCH=0` to disable). Downloads are checked against SHA-256 values pinned in `scripts/`.
- Sandbox is on by default when Docker responds; `CRASHLAB_SANDBOX=0` turns it off. The Sandbox page now says it needs Docker.
- Fixes from the pre-release audit: job table lock, 30-minute job timeout (`CRASHLAB_JOB_TIMEOUT`), cap on concurrent background jobs (`CRASHLAB_MAX_JOBS`, default 4), a failed scan no longer deletes its import, one setup fetch per process with any failure reported in `/setup`, unreadable stored data returns a clear 500, Flow shows load errors and ignores stale predictions, the web proxy rejects non-local Host headers.

## v0.4

- Web UI runs scans and sandbox calls as background jobs and polls `/jobs/{id}`.

## v0.3

- `?background=true` on `POST /runs` and the sandbox POSTs returns a job id; poll `GET /jobs/{id}`.

- Findings in test code, or flagged only by Semgrep style rules, are lowered to `info` with a `note`. Secrets are never lowered.

Added
- Eight static engines (quality, architecture, testing, performance, readiness, repo intel, config security, AI/ML), stored in an `analyses` table, served at `/runs/{id}/analyses`, shown in one generic Insights view.
- JS/TS import graph (regex, imports only) feeding the graph and What-If.
- What-If kinds: remove_function, upgrade_dependency, lose_external_api, alter_schema, apply_recommendation (in addition to delete_file, remove_dependency, change_signature).
- Improvement Roadmap, Compare two runs, rule-based Engineering Tutor, Markdown report download.
- Opt-in Docker sandbox (`CRASHLAB_SANDBOX=1`): locked-down test runner, verified What-If, Fix Arena, regression-test templates, fault injection, Break Point, Crash Replay, profile. One sandbox run at a time.
- `docs/threat-model-L1.md`.

Changed
- With `CRASHLAB_SANDBOX=1` the source copy is kept after a scan; otherwise it is still deleted.

Known gaps
- Sandbox never run against a real Docker container (daemon was down); live tests are skipped.
- Sandbox results are self-reported by the repo's tests.

## v0.2
Static triage (Semgrep, Bandit, Gitleaks, OSV-Scanner), dedup, What-If (delete file, remove dependency, change signature), web UI.
