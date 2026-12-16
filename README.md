# CrashLab

**Upload a repo, get a ranked, evidence-backed security and quality report. Nothing in it is executed unless you ask.**

![status](https://img.shields.io/badge/status-v0.4%20prototype-orange) ![python](https://img.shields.io/badge/python-3.12-blue) ![platform](https://img.shields.io/badge/tested%20on-Windows%20x64-lightgrey) ![licence](https://img.shields.io/badge/licence-MIT-green)

Drop a ZIP or paste a public GitHub URL. CrashLab runs Semgrep, Bandit, Gitleaks and OSV-Scanner on the source without executing project code, merges duplicate findings, ranks them, runs eight static engines (quality, architecture, testing, performance, readiness, repo intel, config security, AI/ML), and shows every result with its evidence. Static results are labelled **predicted**. If Docker is running, it can also run the repo's own tests in a locked-down container for **measured** results.

**[Try it](#try-it)** | **[What it does](#what-it-does)** | **[Screenshots](#screenshots)** | **[Limits](#limits)** | **[Measured](#measured)** | **[Layout](#layout)**

> Prototype. Not production-ready, developed and tested on Windows x64, one author. Read **Limits** before trusting any output.

![Overview of a scan of Vulnerable-Flask-App: 195 findings by severity, files to fix first](docs/img/overview.png)

## Try it

**Live demo:** https://karmanya-singh30.github.io/crashlab/ shows one real scan of a public sample repo (Vulnerable-Flask-App). It is read-only: scanning your own ZIP or URL, the Sandbox tab, and What-If on files outside the sample need CrashLab running on your Windows PC, below. [Download the ZIP](https://github.com/Karmanya-Singh30/crashlab/archive/refs/heads/master.zip), unzip, double-click `run.bat`.

You need [uv](https://docs.astral.sh/uv/), Node 18+, Git and internet access once. No Docker needed for the static analysis.

```powershell
git clone https://github.com/Karmanya-Singh30/crashlab.git
cd crashlab
uv sync
uv run --with uvicorn uvicorn crashlab.api.app:app --factory
```

In a second terminal:

```powershell
node web/server.mjs
```

Open http://127.0.0.1:5173 and drop a ZIP or paste a GitHub URL.

**First run sets itself up.** The API downloads the pinned Gitleaks and OSV-Scanner binaries (SHA-256 checked) and the Semgrep rules in the background. The UI shows a notice while this runs and `GET /setup` reports it. Scans started before it finishes skip the missing scanners and say so. Set `CRASHLAB_AUTOFETCH=0` to turn this off; `scripts/fetch_tools.py` and `scripts/fetch_rules.py` do it by hand. The Semgrep rules are not in this repo (their licence forbids redistribution).

Settings (all optional):

| Variable | Effect |
|---|---|
| `CRASHLAB_DATA` | Where runs and imports live. Default `~/.crashlab` |
| `CRASHLAB_AUTOFETCH=0` | Do not download scanners or rules |
| `CRASHLAB_JOB_TIMEOUT` | Seconds before a background job is marked failed (default 1800) |
| `CRASHLAB_MAX_JOBS` | Concurrent background jobs (default 4) |
| `CRASHLAB_SANDBOX=0` | Keep the Docker sandbox off even if Docker works |
| `CRASHLAB_ORIGINS` | Allowed web UI origins, if you change the UI port |

## What it does

| Area | What you get |
|---|---|
| Scanners | Semgrep, Bandit, Gitleaks, OSV-Scanner, with cross-tool dedup and ranking. Test-code and style-only hits are lowered to `info` with a note; secrets never are |
| Insights | Eight engines behind one view: `GET /runs/{id}/analyses[/{engine}]` |
| Import graph | Python, plus JS/TS import edges (regex only) |
| Blast Radius | Static What-If (`POST /runs/{id}/what-if`): `delete_file`, `remove_dependency`, `change_signature`, `remove_function`, `upgrade_dependency`, `lose_external_api`, `alter_schema`, `apply_recommendation`. The UI offers some of these |
| Reports | Improvement Roadmap, Compare two runs, rule-based Engineering Tutor, Markdown report (`/runs/{id}/report.md`) |
| Sandbox (needs Docker) | Verified What-If, Fix Arena, fault injection, Break Point, Crash Replay, profile |
| Setup | `GET /setup`: which scanners are installed, download state, Docker and sandbox availability |

### Sandbox (needs Docker, otherwise off)

The measured features run the repo's tests inside a container, so they switch on by themselves when a Docker daemon responds and the image (default `python:3.12-slim`) is already pulled. The sandbox never pulls (`--pull never`). `CRASHLAB_SANDBOX=0` forces it off.

Sandbox endpoints return 409 unless Docker responds. The source copy is kept after a scan only when Docker responds at scan time; kept copies go with old imports (20 most recent). One sandbox run at a time server-wide (409 `sandbox busy`). Repo dependencies are not installed in the container, so tests that import third-party packages report collection errors ("could not run here", not "tests are broken").

## Use the API directly

Verified 2026-12-16 on `Vulnerable-Flask-App` (48 files) against the v0.4 build:

```powershell
curl.exe -F "file=@repo.zip" http://127.0.0.1:8000/imports          # -> import_id
curl.exe -X POST -H "content-type: application/json" -d '{\"import_id\":\"<id>\"}' http://127.0.0.1:8000/runs   # -> run_id
curl.exe http://127.0.0.1:8000/runs/<run_id>/findings
```

That run returned 195 deduplicated findings (18 critical, 77 high, 76 medium, 13 low, 11 info) and no scanner errors. The repo is deliberately vulnerable, so the count says nothing about precision.

Dev checks: `uv run pytest` and `uv run ruff check .`

## Screenshots

All three are a scan of [Vulnerable-Flask-App](https://github.com/we45/Vulnerable-Flask-App), a deliberately vulnerable repo.

![Security Centre: filterable findings table with an evidence panel](docs/img/findings.png)

![Flow tab: the import graph, click a file to see the predicted break](docs/img/flow.png)

## Has it been tried?

- Tried: the full test suite (fake runners for the sandbox), the benchmark below, the web UI in a browser, a scan of its own source through the API.
- Not tried: the Docker sandbox against a real container (no Docker daemon on the author's machine); the first-run download from an empty `tools/` and `rules/` (covered by a mocked test only); any OS other than Windows x64.

## Limits

- **Engines are static heuristics.** Output is labelled predicted. Nothing is run, so it can be wrong in both directions.
- **Sandbox results are self-reported.** They come from the repo's own tests; hostile test code can print a fake summary, forge counts or the profile nonce. Redaction of output is a regex and cosmetic. Only the last 4 KB of output is kept, so failure lists can be cut. See the threat model.
- **The Docker sandbox path has not been verified against a real container.** The Docker daemon was not running on the author's machine; all sandbox tests use fake runners and the live tests are skipped. Treat the whole sandbox as untested in practice.
- **JS/TS is import-graph only** (regex, no tree-sitter). No JS/TS-specific engines, and the bundled Semgrep rules are Python-only: a Node repo (tested on dvna) scans with 0 findings and the UI still says all four scanners ran. `remove_dependency` accepts Python identifiers only.
- **E8 (AI/ML) runs only when a Python ML import is found.** Notebook-only repos report none.
- **No LLM anywhere** (ADR-004). The tutor and fixes are rule-based; Fix Arena candidates come from the caller.
- **Profile** uses stdlib `getrusage`, not psutil; max RSS is the largest child, not a total.
- **Semgrep rules are not shipped.** They download on first run (needs internet). Without them the Semgrep scanner reports an error; Bandit, Gitleaks and OSV still run.
- **No authentication.** The API trusts anything that reaches it on loopback. Run it only on `127.0.0.1`; never use `--host 0.0.0.0` or put it behind a public proxy.
- **Auto-downloaded binaries are Windows x64 only.** On other systems install `gitleaks` and `osv-scanner` yourself.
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

The sandbox threat model (what is protected, what is not, assumptions) is in `docs/threat-model-L1.md`. Short version: no network, non-root, read-only repo copy, resource caps, off unless Docker responds; a kernel escape or a hostile test lying about its results are not prevented.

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
- `web/` static UI (Overview, Security Centre, Blast Radius, Insights, Roadmap, Compare, Sandbox, Flow)
- `docs/` dedup spike, security review, threat model, benchmark, UI plan, changelog

## Author

Karmanya Singh, [@Karmanya-Singh30](https://github.com/Karmanya-Singh30).

## Licence

MIT, see `LICENSE`. This covers CrashLab's own code only. Semgrep rules (fetched separately) and the scanner binaries keep their own licences.
