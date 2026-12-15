# Phase 0 spike: can two scanners' findings be deduplicated?

Verdict: **GO-WITH-LIMITS**. T4 re-measured on a seeded random sample; the earlier headline (precision 1.00) was over-optimistic, see Numbers.

## Method
- 12 public Python repos (`data/repos.txt`, pinned SHAs, shallow clones, never executed). T4 added `healthchecks/healthchecks` (Django app, 45.7k LOC) and `sqlmapproject/sqlmap` (security scripts, 191k LOC).
- `semgrep scan --config p/python --metrics off --json` and `bandit -r -f json` per repo (run from `data/raw`, outputs in `data/scan/`), parsed by `src/crashlab/spike/adapters.py`. Totals: semgrep 156, bandit 2925 findings.
- Prototype `src/crashlab/spike/dedup.py` ("full"): different scanners, same file, line ranges within +-2, AND compatible category (CWE sets intersect, or equal category from the hand-built `CATEGORY_RULES` substring map). Merged finding keeps all Evidence; severity = max; confidence = max, +1 level when >=2 scanners agree.
- **Baseline definitions** (computed in `src/crashlab/spike/report.py` from `data/labels.csv`): **naive** = same file and `|sg_line - bd_line| <= 2`. **cwe-only** = same file, a shared CWE id, `|line diff| <= 5`. **full** = the dedup.py rule above.
- Sample: `src/crashlab/spike/sample.py`, seed `20261215`. Universe = every semgrep x bandit pair in the same file within +-5 lines (202 pairs over 7 repos with pairs). Draw 20 from pygoat (a third, the cap) and 40 from all other repos, uniformly. Both repos added in T4 contribute (sqlmap 69 pairs, healthchecks 8).
- Blind labelling: I (the implementer) wrote labels from a sheet showing only repo, file, both lines, rule ids and the source lines, before any strategy output was seen (`RANDOM_DIFFERENT` in `spike/label.py`). Same issue = both findings flag the same weakness at the same code instance (e.g. adjacent md5 calls on lines 243 and 244 are different instances).
- `data/labels.csv` has column `sample`: `random` (60 rows) or `spike` (145 rows, the original full-universe labels from rule-pair judgements; not blind, not random).

## Numbers
Output of `uv run python -m crashlab.spike.report data`, verbatim:

### Random sample (seeded, blind labels; headline)

60 pairs, 48 truly same, 15 distinct rule-pair types (11 with a same-issue pair)

| strategy | merges | TP | FP | FN | precision (95% Wilson) | recall (95% Wilson) |
|---|---|---|---|---|---|---|
| naive (line diff <=2) | 60 | 48 | 12 | 0 | 0.80 [0.68, 0.88] | 1.00 [0.93, 1.00] |
| cwe-only (shared CWE, line diff <=5) | 35 | 33 | 2 | 15 | 0.94 [0.81, 0.98] | 0.69 [0.55, 0.80] |
| full (lines+category) | 49 | 47 | 2 | 1 | 0.96 [0.86, 0.99] | 0.98 [0.89, 1.00] |

### Random sample, pygoat excluded

40 pairs, 34 truly same, 8 distinct rule-pair types (6 with a same-issue pair)

| strategy | merges | TP | FP | FN | precision (95% Wilson) | recall (95% Wilson) |
|---|---|---|---|---|---|---|
| naive (line diff <=2) | 40 | 34 | 6 | 0 | 0.85 [0.71, 0.93] | 1.00 [0.90, 1.00] |
| cwe-only (shared CWE, line diff <=5) | 34 | 32 | 2 | 2 | 0.94 [0.81, 0.98] | 0.94 [0.81, 0.98] |
| full (lines+category) | 35 | 33 | 2 | 1 | 0.94 [0.81, 0.98] | 0.97 [0.85, 0.99] |

### Spike universe (all +-5 pairs plus CWE matches in the original 10 repos; recall over this universe only)

145 pairs, 68 truly same, 30 distinct rule-pair types (15 with a same-issue pair)

| strategy | merges | TP | FP | FN | precision (95% Wilson) | recall (95% Wilson) |
|---|---|---|---|---|---|---|
| naive (line diff <=2) | 123 | 65 | 58 | 3 | 0.53 [0.44, 0.61] | 0.96 [0.88, 0.98] |
| cwe-only (shared CWE, line diff <=5) | 13 | 13 | 0 | 55 | 1.00 [0.77, 1.00] | 0.19 [0.12, 0.30] |
| full (lines+category) | 67 | 67 | 0 | 1 | 1.00 [0.95, 1.00] | 0.99 [0.92, 1.00] |

Reading it:
- Headline is the random sample. **full precision 0.96, 95% Wilson CI [0.86, 0.99]** (47 of 49 merges), recall 0.98 [0.89, 1.00]. The sample has **15 distinct rule-pair types** (11 with a same-issue pair), so it is far less independent than 60 suggests: 33 of the 60 pairs are semgrep md5/sha1 rules vs bandit B324 (3 types), 20 are pygoat, and sqlmap alone contributes 29 pairs (repo split: sqlmap 29, pygoat 20, vulpy 5, healthchecks 5, Vulnerable-Flask-App 1).
- Both full false merges are adjacent but different hash calls (sqlmap `postgres.py` 243/244, `mysql.py` 135/136): the +-2 window plus equal category cannot tell two calls on neighbouring lines apart. The one miss is sqlmap `parse/payloads.py:94` semgrep `use-defused-xml-parse` vs bandit `B314`: no category-map entry. Left unfixed on purpose, it is not among the original 24 misses and fixing it after seeing the sample would tune on the test set.
- Naive is much better on this sample (0.80) than on the spike universe (0.53) because the random sample is dominated by hash-call pairs where same line means same issue. pygoat-excluded naive is still 0.85; naive is only bad where a line hosts two different problems (`app.run(host='0.0.0.0', debug=True)`).
- cwe-only recall is poor (0.69, and 0.19 on the spike universe) because semgrep and bandit often tag different CWEs for the same issue (CWE-668 vs CWE-605 for bind-all; CWE-94 vs CWE-489 for debug mode).
- Spike table: the `full` row is partly in-sample (the category map was written looking at pygoat/vulpy rules, and the bad_host fix below was made after the 24 misses were seen). Do not treat it as validation; the random table is the validation number.

### Reconciling the earlier numbers
The earlier doc said naive P0.54/R0.99 and cwe-only P0.70/R0.65; a later recompute from the CSV disagreed. Recomputing from the pre-T4 CSV with the old columns reproduces the old doc exactly (naive: `near2` 67 TP / 58 FP / 1 FN; cwe-only: `compat` 44 / 19 / 24). So the old arithmetic was not wrong; its **definitions were**. The old "naive" used range overlap widened by 2 (123 vs 125 merges) rather than a line difference, and the old "cwe-only" was not CWE-only: it used the `compatible()` test (CWE intersect OR the hand-built category map) with no line limit, i.e. it leaned on the same map as `full`. The brief's definitions (above) are stricter and give different numbers (spike universe: naive 0.53/0.96, cwe-only 1.00/0.19). The recompute that disagreed was applying the brief's definitions; the old doc was applying different ones without saying so. The tables above use the written definitions only.

## Category-map fixes (T4)
1. Added `("bad_host", "bind-all")`: semgrep `avoid_app_run_with_bad_host` (CWE-668) vs bandit `B104` (CWE-605, mapped to `bind-all`). This was all 24 recall misses of full (same issue, different CWE, no map entry for the semgrep side). Only a map line was needed.
2. The 25th spike miss, vulpy `good/libapi.py` `jwt-python-hardcoded-secret` (line 20) vs `B105` (line 10), is a distance miss, not a map miss; no mapping fixes it. Widening the window is not free: the same shape is a false merge in pygoat `sec_misconfig/app.py`.
3. No other mapping was added. Known gap: `use-defused-xml-parse` / `B314` (see above).

## Caveats (read before trusting the numbers)
- **Not independent.** Effective sample is 15 rule-pair types in the random sample, 30 in the spike universe. CI width reflects pairs, not types; with ~11 same-issue types a few new rule pairs could change precision a lot.
- Labeller = the implementer, single pass, no second rater; blind to strategy output but not to how the strategies work. Ambiguous calls: adjacent md5/sha1 calls (labelled different instances), `avoid_using_app_run_directly` vs `B201` debug (labelled different issue).
- Hashing dominates: `B324` md5/sha1 pairs are 33 of 60 sampled pairs. Repos with real mixed rule coverage (healthchecks) only gave 8 pairs.
- 3 of 12 repos are intentionally vulnerable apps; healthchecks (Django) yielded only sha1/shell/open-redirect pairs, so Django-specific rules are barely exercised.
- One semgrep ruleset (p/python), one other scanner. The "core feature" claim rests on adding more scanners, not tested here.
- Flaskex (200), Vulnerable-Flask-App (420) and flask-boilerplate (408) are under the 2k LOC floor.

## Failure examples
False merges by `full` in the random sample: sqlmap `extra/dbwire/postgres.py` md5 at 244 merged with bandit `B324` at 243 (different calls); `mysql.py` sha1 at 136 with `B324` at 135.
Baseline false merges: naive on pygoat `sec_misconfig/app.py:135`, semgrep `debug-enabled` + bandit `B104` (same line, different problems); naive on pygoat `ssrf_lab/app.py:37`, `ssrf-requests` + `B113`.
