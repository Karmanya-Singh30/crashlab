# T14 benchmark

Reproduce: `uv run python scripts/benchmark.py` (about 10 minutes; add `--osv` to run OSV, which needs network).
Labels live in `scripts/benchmark_labels.csv`.

## Repo count: 12, not 15

Only 12 repos exist on disk in `data/raw` (the Phase 0 set listed in `data/repos.txt`). The target of 15 was **not met**.
Nothing was fetched from the network. All 12 were used. Adding 3 more needs a network clone, which was not authorised.

## Method

Per repo, read from `data/raw` (never written), in this order:
1. `import_local` into a fresh temp dir (file count is the snapshot's `file_count`; `.git` is dropped).
2. `run_scanners` with `semgrep`, `bandit`, `gitleaks`. Semgrep uses the vendored rules (`rules/semgrep/python`).
   **OSV was not run** (it queries the network). Dependency CVEs are therefore not in these numbers.
3. `normalise`, then `enrich`, then `prioritise` (same chain as the API in `api/app.py`).
4. `save_run` into a scratch SQLite file in the system temp dir.

"raw" = findings returned by the scanner adapters. "normalised" = after cross-scanner dedup (strategy "full"). Severity columns are normalised findings.
Scan seconds is wall time of `run_scanners` only, on one Windows machine, so treat it as indicative.

## Results (real output of the command above)

```
scanners run: semgrep, bandit, gitleaks  (osv: not run)
| repo | files | scanner errors | raw | normalised | critical | high | medium | low | info | scan s |
|---|---|---|---|---|---|---|---|---|---|---|
| flask-boilerplate | 104 | none | 9 | 9 | 0 | 0 | 6 | 3 | 0 | 30 |
| Flaskex | 19 | none | 12 | 10 | 0 | 8 | 1 | 1 | 0 | 29 |
| full-stack-fastapi-template | 254 | none | 194 | 194 | 0 | 0 | 17 | 177 | 0 | 32 |
| healthchecks | 1284 | none | 1226 | 1211 | 0 | 67 | 162 | 982 | 0 | 53 |
| microblog | 73 | none | 34 | 29 | 0 | 4 | 19 | 6 | 0 | 29 |
| nanoGPT | 26 | none | 58 | 50 | 0 | 0 | 29 | 21 | 0 | 28 |
| pygoat | 463 | none | 367 | 276 | 0 | 63 | 163 | 50 | 0 | 36 |
| requests | 130 | none | 1055 | 924 | 0 | 9 | 293 | 622 | 0 | 44 |
| sherlock | 56 | none | 50 | 48 | 0 | 2 | 10 | 36 | 0 | 30 |
| sqlmap | 897 | none | 1274 | 1140 | 0 | 232 | 411 | 497 | 0 | 167 |
| Vulnerable-Flask-App | 19 | none | 41 | 29 | 0 | 11 | 11 | 7 | 0 | 29 |
| vulpy | 113 | none | 133 | 89 | 0 | 19 | 60 | 10 | 0 | 30 |
| **total** | 3438 | | 4453 | 4009 | 0 | 415 | 1182 | 2412 | 0 | |
| **median** | 108.5 | | 95.5 | 69.5 | 0.0 | 8.5 | 24.0 | 28.5 | 0.0 | |

repos: 12; findings saved to <scratch sqlite>
sample: 30 of 30 frozen keys found in this run's 4009 normalised findings
{"labelled_in_run": 30, "absent_from_run": 0, "TP": 2, "FP": 24, "unclear": 4}
by detection source: {"semgrep": {"TP": 0, "FP": 6, "unclear": 4}, "bandit+semgrep": {"TP": 1, "FP": 4, "unclear": 0}, "bandit": {"TP": 1, "FP": 14, "unclear": 0}}
sample findings in test code: 18
```

**Noise filter (added after this run).** `normalise` now lowers a finding to `info` (with a `note`) when it sits in test code (a `test`/`tests`/`spec`/`fixtures` directory, `test_*.py`, `conftest.py`, `*_test.py`, `*.test.js`) or when every rule behind it is a Semgrep `best-practice`/`maintainability` rule. Gitleaks hits are never lowered. Replayed on the 30 frozen labels (rule and path only, no rescan): 19 of the 24 FP are lowered, 0 of the 2 TP, 0 of the 4 unclear. Same 30 labels the rule was designed against, so this is a fit, not a held-out result; the 5 remaining FP are production-code cases (md5/sha1 uses, csrf_exempt, random for jitter) that need per-finding context.

**Noise filter on a fresh sample.** 30 more findings drawn with seed 20261216 from the same saved run (4,009 minus the first 30; `scripts/benchmark_labels_heldout.csv`), labelled before the filter was applied, source lines fetched at the pinned commits. Result: 2 TP, 28 FP, 0 unclear. The filter lowers 23 of 28 FP and 0 of 2 TP. Caveats: 23 of the 28 FP are in test files, and those labels follow from the path, so this partly measures the rule against itself; the real signal is that none of the 7 production-code findings were lowered wrongly. Only 2 TP, one labeller (an AI agent), and the rest of the 4,009 are untouched. The 5 FP still shown are production-code style or intended-use cases (random for parameter noise, md5 for a legacy hash, bare except).

Observations (from the table): no scanner errors on any repo. No finding was rated critical. Dedup removed 444 of 4453 raw findings (10%);
it removed none on flask-boilerplate and full-stack-fastapi-template, 15 on healthchecks, and 91 of 367 (25%) on pygoat.

## False-positive sample

- Pool: all 4009 normalised findings across the 12 repos, sorted by key `repo|file|line|first-evidence-rule`.
- Draw: `random.Random(20261215).sample(pool, 30)` (the same seed as the Phase 0 sample). Plain uniform, not stratified.
- The 30 keys were then frozen into `scripts/benchmark_labels.csv`; the script reuses them so labels stay attached to the same findings.
- Labelling: one reader (the benchmark author, an AI agent, not a security expert) read about 7 lines of code around each finding plus the rule message and used the one-line reason in the CSV. Gitleaks lines are withheld by the tool; no secret values were read.
- Rules used:
  - **TP**: the flagged construct is present and the claimed risk applies in production-style code (a deliberately vulnerable fixture still counts if the finding is accurate).
  - **FP**: the construct is absent, or the risk does not apply in context: test code, non-security use (jitter RNG, cache-key hash), or protocol-mandated (NTLM MD5). This is "not actionable", not "scanner is wrong", so it is stricter than a pure false-positive rate.
  - **unclear**: the answer depends on code not traced (here, whether `|safe` or `set_password` input is sanitised upstream).

Result: 2 TP, 24 FP, 4 unclear out of 30. 18 of the 30 are in test files. By detection source: bandit only 14 FP, 1 TP; semgrep only 6 FP, 4 unclear; bandit+semgrep 4 FP, 1 TP.
The two TPs are a production `assert` guard (low) and string-formatted SQL in sqlmap's own vulnerable test server.

## Limits

- **12 repos, not 15.** All Python, mostly small or well-known; three deliberately vulnerable (pygoat, Vulnerable-Flask-App, vulpy) and two large (healthchecks, sqlmap) dominate counts.
  Totals are driven by `sqlmap`, `healthchecks`, `requests`; the median is the better summary.
- **Sample of 30 is small and uniform.** With 18 of 30 in tests the sample mostly measures bandit `B101` and Semgrep best-practice noise on large repos, because those repos contribute most findings. A 95% interval on 24/30 is wide (roughly 61% to 91%). The sample does not support a claim about FP rate per scanner, per rule, or on small repos, and no claim of recall: false negatives were not measured.
- **Labels are one reader's judgement**, not double-labelled, and 4 are unclear. "FP" includes non-actionable cases.
- **OSV not run.** No dependency vulnerabilities counted. Gitleaks ran without error; none of the 30 sampled findings came from it (per-scanner gitleaks counts were not broken out).
- **Scanner output drifted between runs.** A first run gave sqlmap raw 1271 / normalised 1137; two later runs gave 1274 / 1140 (repo files unchanged, mtimes checked). Cause not investigated (suspect per-file Semgrep timeouts under load). Two later runs matched exactly. Hence the frozen sample keys; a redraw could shift picks.
- Scan seconds are single-run wall times on a loaded desktop machine.
- Severity is the pipeline's own rating, not a measure of true risk.
