# T15 security review: ingest, scanners, API, store

Scope: `src/crashlab/ingest/core.py`, `src/crashlab/scanners/{runner,adapters}.py` (plus the re-exported `spike/adapters.py` parsers), `src/crashlab/api/app.py`, `src/crashlab/core/store.py`. Commit `aa0a5cb`. Read-only; PoCs ran from a scratchpad outside the repo (`poc_ingest.py`, `poc_api.py`, `poc_scan.py`), using the project venv (starlette 1.10.0, fastapi 0.168.1). The scanner PoC used fake canary strings, never real secrets. OSV was not run, so no network calls were made.

**No Critical open. One High open (H1: secret values reach the DB and API via Bandit messages).**

## Findings (ranked)

| # | Sev | Where | Issue | Reproduced |
|---|-----|-------|-------|-----------|
| H1 | High | spike/adapters.py:78 (bandit `issue_text`) | Bandit B105/B106/B107 messages carry the full hardcoded secret literal into Findings, SQLite and the API | Yes |
| M1 | Medium | api/app.py:51-56 | The whole upload is spooled to disk before the size check runs | Yes |
| M2 | Medium | api/app.py:50-87 | No auth or Origin check, imports are never deleted, and scans run synchronously | Yes (upload part) |
| M3 | Medium | scanners/runner.py:76-80 | `# nosemgrep` in the scanned repo suppresses Semgrep findings | Yes |
| L1 | Low | ingest/core.py:163-170 | Case-collision or Windows-invalid zip names raise an unhandled OSError, giving HTTP 500 | Yes |
| L2 | Low | spike/adapters.py:68 (semgrep message) | Rule messages interpolate metavariables, so source text reaches Findings, the DB and the API | Yes |
| L3 | Low | runner.py:20,68 / 51,57 | Host paths leak in Semgrep rule_id and in scanner_errors | Yes (rule_id) |
| L4 | Low | ingest/core.py:254-259 | The GitHub clone has no size cap until the 120 s timeout | No (code review) |
| L5 | Low | runner.py:46, core.py:234 | A timeout kills only the direct child; grandchildren (semgrep-core, git-remote-https) can survive | No (unverified) |
| L6 | Low | runner.py:80,106 | Per-file scan caps (Semgrep 2 MB, Gitleaks 5 MB) sit below the 25 MB ingest cap, so padding a file hides it | No (code review) |

### H1: secret values leak through Bandit messages
`bandit_findings` copies `r["issue_text"]` verbatim into `Evidence.message` (spike/adapters.py:78). For B105, B106 and B107, Bandit's text is `Possible hardcoded password: '<literal>'`. That message is saved by `save_run` (store.py:30) and returned by `/runs/{id}/findings` and `/evidence`. This contradicts store.py:1 ("the contract holds no secret values"), and it undoes the Gitleaks redaction, because the same token is reported twice: redacted by Gitleaks, verbatim by Bandit.
PoC (fake canaries): `password = "FAKEPW_canary_9999"`, a `password=` default argument, a `password=` keyword argument, and `aws_secret_access_key = "<fake 40-char>"` / `github_token = "ghp_<fake>"`. All 5 Bandit findings contained the literal in `message`. The 2 Gitleaks findings for the same tokens did not.
CVSS 3.1 about 6.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N): the unauthenticated API returns the secret to anyone who can reach the port or obtain the run id, and it persists at rest in runs.sqlite. Rated High rather than Medium because exposing secret values is the exact invariant the project claims.
Fix: for B105, B106 and B107 (or for every Bandit finding), replace `issue_text` with a fixed per-test string, e.g. `test_name`. Add a regression test that asserts a canary literal is absent from the Finding JSON.

### M1: upload spooled before the limit check
`post_import` takes `file: UploadFile`, so Starlette parses the full multipart body into a SpooledTemporaryFile before the handler runs. The Content-Length check at line 54 and the counted copy at lines 60-65 therefore only run after the whole body is on disk. Chunked requests carry no Content-Length at all. Scenario: one request of tens of GB fills the temp volume (transiently, until the request ends). PoC: with `max_total_bytes=100_000`, a 5,000,000-byte upload returned 413, and an instrumented `UploadFile.write` showed **5,000,000 bytes spooled before the handler ran**. The code comment admits the spooling, but the header check is ineffective, not partial. Fix: check Content-Length in middleware or a raw `request.stream()` handler before parsing, and put a reverse-proxy body limit in front.

### M2: unauthenticated, CSRF-able, unbounded state
There is no auth, and no Origin or Host check. `POST /imports` accepts `multipart/form-data`, which browsers send cross-origin without a preflight. PoC: an upload with `Origin: http://evil.example` returned **201**. Each import persists up to 200 MB under `data/imports/<id>` with no cleanup path. Any web page the user visits while the API runs on localhost can loop uploads and fill the disk. `/runs` is not CSRF-able: a `text/plain` body returned 422. Anyone who can reach the port can also call `/runs` repeatedly. Each call blocks a threadpool worker for up to 4 x 300 s (`post_run`, line 80), so about 40 requests exhaust the pool. Fix: reject requests whose Origin is not allowlisted, add a token, add a quota or TTL on imports, and cap concurrent runs.

### M3: `# nosemgrep` honoured
`--disable-nosem` is not passed. Bandit `# nosec` (`--ignore-nosec`) and `gitleaks:allow` are explicitly neutralised, but Semgrep's inline suppression is not. PoC: in a repo with `subprocess.call(x, shell=True)`, `hashlib.md5(x)` and `eval(x)` each on two lines, one with `# nosemgrep`, Semgrep reported only the unmarked lines (4, 6, 8). Bandit reported both. Fix (verified): add `--disable-nosem`. Rerunning the same command with it reported lines 3 to 8.
Verified fine in the same run: a planted `.semgrep.yml` rule (`PLANTED`) did not fire, and a `.semgrepignore` listing `app.py` did not hide it.

### L1: unhandled OSError on some zip names
Zip `a` + `A/b.py` gives FileExistsError. `a/b.py` + `A` gives PermissionError. `x<y>.py` gives OSError 22. None of these is an IngestError, so the API returns a bare 500 instead of a 422 skip. Cleanup does work (dest removed, confirmed). Impact is a rejected archive and an error-path inconsistency, with no escape. Fix: case-fold directory prefixes into `seen`, reject `<>:"|?*` in `_bad_path`, or catch OSError per entry and record a Skip.

### L2: source text in Semgrep messages
Fifteen vendored rules use `$VAR` in `message:`, and Semgrep renders the matched text into the message. PoC: `d["FAKEKEY_canary_4242"]` was assigned twice, and the finding message read ``key `"FAKEKEY_canary_4242"` in `d` is assigned twice``. The canary was found in the Finding JSON, which `save_run` stores and `/findings` and `/evidence` return. This contradicts the invariants in `store.py:1` and `spike/adapters.py:1` ("never matched source text"). A secret used as a metavariable-bound literal would leak. However, the vendored secret rules (`hardcoded-password-default-argument`, boto3 `hardcoded-token`, flask `avoid_hardcoded_config_SECRET_KEY`) were run against fake secrets and did **not** render the value, so this stays Low. The 15-file count comes from single-line `message:` matches only. Block-scalar messages were checked empirically, not exhaustively. Fix: drop or strip interpolated metavariable text, or keep only rule metadata (e.g. `metadata.shortDescription`) and the rule id.

### L3: host path disclosure
Semgrep derives `check_id` from the config path, so rule_ids come out as `D.Dev.Projects.crashlab.rules.semgrep.python...` (seen in the PoC output). This leaks the install path and makes finding ids differ per machine. `ScannerError` messages carry the OSError text and a 300-character stderr tail (runner.py:51,57), which are returned in `scanner_errors`. Fix: strip the rules-dir prefix from check_id, and sanitise error strings before returning them.

### L4-L6 (not reproduced)
- L4: `git clone --depth 1` is bounded only by time. The caps are applied afterwards in `_copy_tree`, so a large repo can write several GB into `%TEMP%` within 120 s. This path is not reachable from the API, which accepts only zip uploads.
- L5: `subprocess.run(timeout=)` calls `kill()` on the direct child only. On Windows, child processes can outlive the timeout and keep using CPU or network, and open handles can make `_rmtree(tmp)` fail. Use a Job Object or kill the process tree.
- L6: a file between 2 MB and 25 MB is ingested but skipped by Semgrep, and one over 5 MB is skipped by Gitleaks. Record these as skips so a clean result isn't mistaken for full coverage.

## Checked and clean
- Zip-slip: the PoC skipped `../`, absolute paths, `C:/`, and backslash names (which zipfile normalises). The `resolve().is_relative_to(root)` re-check holds. Symlink entries are skipped by mode, and zipfile never creates links anyway. Encrypted entries are rejected.
- Zip bomb: 30 MB of zeros was rejected with `compression_ratio`. Totals are counted on the bytes actually written (200 MB, 20k files, 25 MB per file), so overlapping-entry bombs stay bounded by the total cap.
- Command or argument injection: every subprocess call uses an argument list with no shell. Repo paths are resolved absolute paths. The git URL is rebuilt as `https://github.com/{owner}/{repo}.git` after `--`. `GITHUB_RE.fullmatch` rejected the host tricks tested (`github.com.evil.com`, `github.com@evil`, `..`, `file://`, query string) and `--upload-pack=` (the `=` is not in the allowed character class). Other `protocol.*` handlers are disabled, and hooks, LFS and submodules are off.
- SSRF and local file read: the API has no URL import. `import_github` hard-codes the host.
- API ids: the hex32 `fullmatch` blocks traversal (an encoded `..%2f` gave 404). The evidence index is bounds-checked (`-1` gave 404).
- SQL: store.py uses only parameterised queries.
- Gitleaks: the adapter never reads `Secret`, `Match` or `Fingerprint`. `--redact` is set, stderr is withheld, and the report lives in a deleted temp dir. Verified: fake `github-pat` and `generic-api-key` hits produced messages without the value. (The value still leaks through Bandit; see H1.)
- Project configs: `.semgrep.yml` and `.semgrepignore` are not honoured (PoC). Bandit gets an explicit `--ini` and `--ignore-nosec` (PoC shows nosec lines reported). Gitleaks and OSV get explicit `--config`.

Not checked: OSV live run (network), the GitHub clone path live, Windows child-process survival (L5), and the memory cost of `zf.infolist()` on a zip with millions of minimal entries before the count check (core.py:140-142; possible Low).
