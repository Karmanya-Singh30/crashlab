# Crashlab report: 58f2431b8e7b42f999f3768252fe8c09

Run `58f2431b8e7b42f999f3768252fe8c09`. 195 findings.

## Severity

| Severity | Count |
|---|---|
| critical | 18 |
| high | 77 |
| medium | 76 |
| low | 13 |
| info | 11 |

## Top findings

- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.
- **critical** `Vulnerable-Flask-App/app/requirements.txt:1` vulnerable-dependency [unverified]: Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability.

## Analyses

### AI/ML Review
*predicted: static analysis, no code run*

No ML code detected

### Architecture
*predicted: static analysis, no code run*

4 modules, 0 internal imports, 0 dependency cycles.

### Config Security
*predicted: static analysis, no code run*

1 config issue(s) could exist across 1 file(s); trivy not installed.

### Performance (static)
*predicted: static analysis, no code run*

Predicted from 3 Python files (static, nothing measured): 0 patterns that could be slow.

### Code Quality
*predicted: static analysis, no code run*

3 Python files, 19 functions, 2 possible issues

### Production Readiness
*predicted: static analysis, no code run*

Checklist of observable signals, not a readiness certificate: 4 of 14 checks show a signal (28.6% signal ratio only). A pass means a file or pattern exists, not that it works.

### Repo Intelligence
*predicted: static analysis, no code run*

11 endpoints, 2 models/schemas, 3 config files, 2 classes and 17 top-level functions found by static reading; routes and models could be missed when built dynamically.

### Testing
*predicted: static analysis, no code run*

1 test files, 0 test functions, 2 modules no test imports, 0 tests that look assert-free, 0 skipped; no coverage data.

## Roadmap

1. **Fix 18 critical vulnerable-dependency findings** (effort M): Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability. Impact: A known vulnerability in a third-party package may be reachable from the app. Files: `Vulnerable-Flask-App/app/requirements.txt`
2. **Fix 2 high sql-injection findings** (effort M): Use parameterised queries or an ORM's bound parameters. Never build SQL with string formatting. Impact: Attacker can read, modify or delete database contents by altering the query. Files: `Vulnerable-Flask-App/app/app.py`
3. **Fix 3 high uncategorised findings** (effort M): Scanners flagged uncategorised at high severity. Impact: Removes high-severity uncategorised findings. Files: `Vulnerable-Flask-App/app/app.py`
4. **Fix 71 high vulnerable-dependency findings** (effort M): Upgrade to the fixed version named in the advisory, then re-run the scan. If no fix exists, pin and assess reachability. Impact: A known vulnerability in a third-party package may be reachable from the app. Files: `Vulnerable-Flask-App/app/requirements.txt`
5. **Fix 1 high weak-hash finding** (effort S): Use SHA-256 or better for integrity, and a password hash (argon2, bcrypt, scrypt) for passwords. Impact: MD5/SHA-1 are collision-prone; hashed passwords or signatures can be forged or cracked. Files: `Vulnerable-Flask-App/app/app.py`
6. **Add tests for 1 untested hot module** (effort M): No test imports them, and they have findings or many dependents. Impact: Regressions in widely used code get caught. Files: `Vulnerable-Flask-App/app/app.py`
7. **Add: logging** (effort S): no logging/structlog/loguru import found (20 bare print calls seen) Impact: Closes a production-readiness gap (observable signal only).
8. **Add: health endpoint** (effort S): no /health, /healthz or /ready route string found Impact: Closes a production-readiness gap (observable signal only).
9. **Add: CI config** (effort S): no CI configuration file found Impact: Closes a production-readiness gap (observable signal only).
10. **Add: tests present** (effort S): no test files found Impact: Closes a production-readiness gap (observable signal only).
11. **Add: documentation** (effort S): no README or docs/ found Impact: Closes a production-readiness gap (observable signal only).
12. **Add: Dockerfile non-root USER** (effort S): Dockerfile has no non-root USER, so the container could run as root Impact: Closes a production-readiness gap (observable signal only).
13. **Add: Dockerfile HEALTHCHECK** (effort S): Dockerfile has no HEALTHCHECK Impact: Closes a production-readiness gap (observable signal only).
14. **Add: license** (effort S): no LICENSE file found Impact: Closes a production-readiness gap (observable signal only).
15. **Add: error handling** (effort S): 1 bare except and 0 except-pass handlers could hide failures Impact: Closes a production-readiness gap (observable signal only).

## Limits

- Static results are predicted from the code as written; nothing was run unless an analysis is labelled measured.
- Scanner findings are unverified unless marked confirmed. Secret values and code excerpts are not included.
- Counts are not a quality score.
