# crashlab

Static security triage for Python repos. It imports a repo (ZIP upload), runs Semgrep, Bandit, Gitleaks and OSV-Scanner without executing project code, merges duplicate findings across tools, ranks them, and shows each finding with its evidence.

Status: v0.2, Trust Level 0 (static only). Not production-ready. Python repos only; developed and tested on Windows x64.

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

Scanner binaries: run `uv run python scripts/fetch_tools.py` to download pinned Gitleaks and OSV-Scanner (Windows x64, SHA-256 checked) into `tools/bin/`; `scripts/check_tools.py` verifies them. Bandit and Semgrep come from `uv sync`. Semgrep rules are not in this repo (Semgrep Rules License v1.0 forbids redistribution): run `uv run python scripts/fetch_rules.py` once to download them from Semgrep at commit `bcee624`, under that licence.

## Demo

Start the API as above, then zip a repo and post it (verified 2026-12-16 on `Vulnerable-Flask-App`, 48 files):

```powershell
curl.exe -F "file=@repo.zip" http://127.0.0.1:8000/imports          # -> import_id
curl.exe -X POST -H "content-type: application/json" -d '{\"import_id\":\"<id>\"}' http://127.0.0.1:8000/runs   # -> run_id
curl.exe http://127.0.0.1:8000/runs/<run_id>/findings
```

That run returned 195 deduplicated findings (18 critical, 82 high, 81 medium, 14 low) and no scanner errors. The repo is deliberately vulnerable, so the count says nothing about precision; see Measured.

## What it does not do (yet)

- **No user auth on the API.** It refuses foreign `Origin` and `Host` headers (drive-by pages, DNS rebinding) and caps upload bytes as they stream in. Any local process can still call it, so keep it on localhost. Set `CRASHLAB_ORIGINS` if the web UI port changes. See `docs/security-review-T15.md` (M2, partly addressed).
- **Imports are deleted after a scan.** The 20 most recent uploads are kept; older abandoned ones are evicted. Re-running a deleted import returns 404.
- **Runs are synchronous.** `POST /runs` holds a worker until the scan finishes (up to 20 minutes).
- **Import:** ZIP upload and public GitHub URL (https, cloned with hooks off) in the UI. Local folder import exists in code but not in the UI.
- **What-If is a static prediction, not an experiment.** No code is run and nothing is measured. Dynamic imports, renames with `as`, subclasses, and non-Python references (Dockerfile, CI) are invisible to it; every result lists its limits. There is no verified-experiment mode.
- **OSV needs network** for vulnerability lookups.
- **Semgrep rule licence:** the rules are internal-use only under Semgrep Rules License v1.0, so you download them yourself with `scripts/fetch_rules.py`. Without them the Semgrep scanner reports an error and Bandit, Gitleaks and OSV still run.

## What-If and Blast Radius

Each run stores a static import graph (`GET /runs/{id}/graph`). `POST /runs/{id}/what-if` predicts what breaks if you delete a file, remove a third-party dependency (by import name, e.g. `yaml`), or change a function signature: affected modules, findings in them, and entry points reached. The UI shows it under **Blast Radius**, always labelled "predicted, no code run".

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
- `web/` static UI (Overview, Security Centre, Finding Inspector, Blast Radius)
- `docs/` dedup spike, security review, benchmark, UI plan

## Licence

MIT, see `LICENSE`. This covers CrashLab's own code only. Semgrep rules (fetched separately) and the scanner binaries keep their own licences.
