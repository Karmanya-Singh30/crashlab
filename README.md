# crashlab

Analysis workbench for Python repos (with an import graph for JS/TS). Upload a repo (ZIP or public GitHub URL) and CrashLab runs Semgrep, Bandit, Gitleaks and OSV-Scanner without executing project code, merges duplicate findings, runs eight static engines, and shows every result with its evidence. An opt-in Docker sandbox can also run the repo's own tests for measured results.

Status: v0.3. Not production-ready. Developed and tested on Windows x64. Read **Limits** before trusting any output.

## What is in v0.3

**Static (nothing is executed; results are labelled predicted):**
- Scanners: Semgrep, Bandit, Gitleaks, OSV-Scanner, with cross-tool dedup and ranking.
- Eight engines, one generic **Insights** view: quality, architecture, testing, performance, readiness, repo intel, config security, AI/ML. Served at `GET /runs/{id}/analyses[/{engine}]`.
- Import graph: Python, plus JS/TS (regex-based import edges only).
- What-If (`POST /runs/{id}/what-if`), kinds: `delete_file`, `remove_dependency`, `change_signature`, `remove_function`, `upgrade_dependency`, `lose_external_api`, `alter_schema`, `apply_recommendation`. Returned by the API; the Blast Radius view offers only some of the kinds.
- Improvement Roadmap (`/runs/{id}/roadmap`), Compare two runs (`/compare?before=&after=`), rule-based Engineering Tutor (`/runs/{id}/tutor/{finding_index}`), Markdown report (`/runs/{id}/report.md`).

**Opt-in Docker sandbox (measured; see below):** verified What-If (`verify-whatif`), Fix Arena (`arena`), fault injection (`faults`), Break Point (`breakpoint`), Crash Replay (`replay`), profile (`profile`).

## Run it

```powershell
uv sync
uv run pytest
uv run ruff check .
```

API (uvicorn is not a project dependency, so it is added at run time):

```powershell
$env:CRASHLAB_DATA = "C:\crashlab-data"   # optional; default ~/.crashlab
uv run --with uvicorn uvicorn crashlab.api.app:app --factory
```

Web UI (a static server that proxies `/api/*` to the API; start the API first):

```powershell
node web/server.mjs
```

Scanners set themselves up: on first API start, the pinned Gitleaks and OSV-Scanner (Windows x64, SHA-256 checked) and the Semgrep rules (commit `bcee624`, downloaded from Semgrep under its licence; Semgrep Rules License v1.0 forbids redistribution, so they are not in this repo) are fetched in the background. Needs internet once; set `CRASHLAB_AUTOFETCH=0` to disable. `scripts/fetch_tools.py` and `scripts/fetch_rules.py` do the same by hand. Bandit and Semgrep come from `uv sync`. Until the download finishes, a scan reports the missing scanner as not run.

### Sandbox (needs Docker, otherwise off)

Static analysis needs no Docker. The measured features (tests, fault injection, break point, replay, profile, verified what-if) run the repo's tests inside a locked-down container, so they switch on by themselves when a Docker daemon responds and the image (default `python:3.12-slim`) is already pulled; the sandbox never pulls (`--pull never`). `CRASHLAB_SANDBOX=0` forces it off.

Sandbox endpoints return 409 unless Docker responds. The source copy is kept after a scan (needed to run tests) only when Docker responds at scan time; Kept copies are evicted with old imports (20 most recent). One sandbox run at a time server-wide (409 `sandbox busy`). Repo dependencies are not installed in the container, so tests that import third-party packages report collection errors ("could not run here", not "tests are broken").

The web UI Sandbox view has forms for verify, arena, fault injection, Break Point, Crash Replay and profile. The success paths of these forms have never been exercised against a real container.

## Demo

Start the API as above, then zip a repo and post it (verified 2026-12-16 on `Vulnerable-Flask-App`, 48 files, against the v0.2 build):

```powershell
curl.exe -F "file=@repo.zip" http://127.0.0.1:8000/imports          # -> import_id
curl.exe -X POST -H "content-type: application/json" -d '{\"import_id\":\"<id>\"}' http://127.0.0.1:8000/runs   # -> run_id
curl.exe http://127.0.0.1:8000/runs/<run_id>/findings
```

That run returned 195 deduplicated findings (18 critical, 82 high, 81 medium, 14 low) and no scanner errors. The repo is deliberately vulnerable, so the count says nothing about precision; see Measured.

## Limits

- **Engines are static heuristics.** Output is labelled predicted. Nothing is run, so it can be wrong in both directions.
- **Sandbox results are self-reported.** They come from the repo's own tests; hostile test code can print a fake summary, forge counts or the profile nonce. Redaction of output is a regex and cosmetic. Only the last 4 KB of output is kept, so failure lists can be cut. See the threat model.
- **The Docker sandbox path has not been verified against a real container.** The Docker daemon was not running on the author's machine; all sandbox tests use fake runners and the live tests are skipped. Treat the whole sandbox as untested in practice.
- **JS/TS is import-graph only** (regex, no tree-sitter). No JS/TS-specific engines. `remove_dependency` accepts Python identifiers only.
- **E8 (AI/ML) runs only when a Python ML import is found.** Notebook-only repos report none.
- **No LLM anywhere** (ADR-004). The tutor and fixes are rule-based; Fix Arena candidates come from the caller.
- **Profile** uses stdlib `getrusage`, not psutil; max RSS is the largest child, not a total.
- **Semgrep rules are not shipped.** Fetch them with `scripts/fetch_rules.py`. Without them the Semgrep scanner reports an error; Bandit, Gitleaks and OSV still run.
- **Local-only API with no user auth.** It refuses foreign `Origin` and `Host` headers and caps upload bytes as they stream in, but any local process can call it. Keep it on localhost. Set `CRASHLAB_ORIGINS` if the web UI port changes. See `docs/security-review-T15.md`.
- **Imports are deleted after a scan** (except the source copy kept when Docker is available). The 20 most recent uploads are kept. Re-running a deleted import returns 404.
- **Runs block unless you ask otherwise.** `POST /runs` holds a worker until the scan finishes (up to 20 minutes); the sandbox endpoints do too (Break Point: up to about 18 minutes, 9 runs x 120 s). Add `?background=true` to `POST /runs` or to any sandbox POST to get `202` and a `job_id` at once, then poll `GET /jobs/{job_id}` (`running`, `done` with the normal response body in `result`, or `error` with the HTTP status it would have returned). Jobs live in memory: a server restart loses them, and only the newest 50 are kept. The sandbox lock is still taken up front, so a busy sandbox answers `409` immediately. The web UI uses background jobs for scans and sandbox runs and polls every 1.5 s.
- **Import:** ZIP upload and public GitHub URL (https, cloned with hooks off) in the UI. Local folder import exists in code but not in the UI.
- **What-If static limits:** dynamic imports, renames with `as`, subclasses (followed by base name, reported as possible), and non-Python references (Dockerfile, CI) can be invisible; every result lists its limits. Only `delete_file` and `remove_dependency` can be measured in the sandbox; other kinds are rejected there (422).
- **OSV needs network** for vulnerability lookups.
- **Trivy** (config scan) runs only if `trivy` is on PATH, with update, version and telemetry checks off; it then needs its checks bundle already present locally, otherwise it reports an error.
- **Native Linux Docker is untested:** the sandbox temp dir is made world-readable (0755) for the container's uid 65534, but this was not verified against a real container.
- Regression-test templates (`GET /runs/{id}/regression-tests`) are static text generated from findings, not measured.
- Production Readiness is a checklist, never a certificate.

## Security model

The sandbox threat model (what is protected, what is not, assumptions) is in `docs/threat-model-L1.md`. Short version: no network, non-root, read-only repo copy, resource caps, opt-in only; a kernel escape or a hostile test lying about its results are not prevented.

## Measured

Benchmark on 12 Phase 0 repos (`uv run python scripts/benchmark.py`, details in `docs/benchmark.md`):

- 4,009 normalised findings from 4,453 raw (10% removed by dedup).
- A 30-finding random sample was labelled by one reader: 2 true positives, 24 false positives (not actionable: test code, non-security use, protocol-mandated), 4 unclear.
- n=30 is small. The 95% interval on 24/30 is roughly 61% to 91%. No claim is made about recall, per-scanner precision, or about repos outside this set.
- The target was 15 repos; only 12 were available locally.

Treat these numbers as a first measurement, not evidence of tool quality.

## Layout

- `src/crashlab/ingest/` safe import (ZIP, local, GitHub) with limits
- `src/crashlab/inventory/` stack and entry-point detection
- `src/crashlab/scanners/` runner and adapters for the four scanners
- `src/crashlab/core/` normalise (dedup + ratings) and SQLite run store
- `src/crashlab/advice/` remediation text and prioritisation
- `src/crashlab/api/` FastAPI endpoints
- `src/crashlab/graph/` import graph and static What-If
- `src/crashlab/engines/` the eight static engines
- `src/crashlab/reports/` roadmap, compare, tutor, report
- `src/crashlab/sandbox/` Docker runner, verify/arena, faults, break point, replay, profile
- `web/` static UI (Overview, Security Centre, Finding Inspector, Blast Radius, Insights, Roadmap, Compare)
- `docs/` dedup spike, security review, threat model, benchmark, UI plan, changelog

## Licence

MIT, see `LICENSE`. This covers CrashLab's own code only. Semgrep rules (fetched separately) and the scanner binaries keep their own licences.
