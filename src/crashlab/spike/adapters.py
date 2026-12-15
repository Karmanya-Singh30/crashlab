"""Scanner JSON -> Finding. Only locations and rule metadata are kept, never matched source text."""
from __future__ import annotations

import hashlib
import re

from crashlab.findings import Confidence, Evidence, Finding, Severity

_SEMGREP_SEV = {"INFO": Severity.low, "WARNING": Severity.medium, "ERROR": Severity.high}
_LEVEL = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}

# Hand-built rule-id substring -> category, used when a CWE is missing or differs. First hit wins.
CATEGORY_RULES: list[tuple[str, str]] = [
    ("B602", "command-injection"), ("B605", "command-injection"), ("B604", "command-injection"),
    ("B607", "command-injection"), ("B603", "command-injection"), ("B609", "command-injection"),
    ("B608", "sql-injection"), ("B201", "debug-mode"), ("B105", "hardcoded-secret"),
    ("B106", "hardcoded-secret"), ("B107", "hardcoded-secret"), ("B324", "weak-hash"),
    ("B303", "weak-hash"), ("B301", "deserialization"), ("B506", "deserialization"),
    ("B403", "deserialization"), ("B701", "xss"), ("B703", "xss"), ("B113", "no-timeout"),
    ("B307", "code-injection"), ("B102", "code-injection"), ("B310", "url-scheme"),
    ("B501", "tls-verify"), ("B104", "bind-all"), ("B101", "assert"),
    ("bad_host", "bind-all"),  # semgrep avoid_app_run_with_bad_host == bandit B104; was the 24 recall misses
    ("subprocess", "command-injection"), ("os-system", "command-injection"),
    ("dangerous-system-call", "command-injection"), ("shell", "command-injection"),
    ("sql", "sql-injection"), ("debug", "debug-mode"), ("md5", "weak-hash"), ("sha1", "weak-hash"),
    ("hashlib", "weak-hash"), ("pickle", "deserialization"), ("yaml", "deserialization"),
    ("autoescape", "xss"), ("jinja", "xss"), ("xss", "xss"), ("mark-safe", "xss"),
    ("hardcoded", "hardcoded-secret"), ("secret", "hardcoded-secret"), ("password", "hardcoded-secret"),
    ("eval", "code-injection"), ("exec", "code-injection"), ("timeout", "no-timeout"),
    ("insecure-transport", "cleartext-http"), ("verify", "tls-verify"), ("csrf", "csrf"),
]


def category_for(rule_id: str) -> str:
    return next((c for k, c in CATEGORY_RULES if k in rule_id), "")


def _cwes(raw) -> list[str]:
    if isinstance(raw, dict):
        raw = [f"CWE-{raw['id']}"] if raw.get("id") else []
    elif isinstance(raw, str):
        raw = [raw]
    return sorted({m for r in raw or [] if (m := (re.match(r"CWE-\d+", r) or [None])[0])})


def _rel(path: str, repo: str) -> str:
    p = path.replace("\\", "/")
    return p[len(repo) + 1:] if p.startswith(repo + "/") else p  # scan ran from the clones dir


def _make(source, rule, repo, path, line, end, sev, conf, msg, cwe, col=0) -> Finding:
    fid = hashlib.sha1(f"{source}|{rule}|{repo}|{path}|{line}|{col}|{msg}".encode()).hexdigest()[:12]
    return Finding(
        id=fid, severity=sev, confidence=conf, file=_rel(path, repo), line=max(line, 1),
        end_line=end, category=category_for(rule), cwe=cwe,
        evidence=[Evidence(source=source, rule_id=rule, severity=sev, confidence=conf, message=msg)],
    )


def semgrep_findings(data: dict, repo: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        x = r["extra"]
        md = x.get("metadata", {})
        conf = Confidence[_LEVEL.get(str(md.get("confidence", "LOW")).upper(), "low")]
        out.append(_make("semgrep", r["check_id"], repo, r["path"], r["start"]["line"], r["end"]["line"],
                         _SEMGREP_SEV.get(x.get("severity", "INFO"), Severity.low), conf,
                         x.get("message", ""), _cwes(md.get("cwe")), r["start"]["col"]))
    return out


def bandit_findings(data: dict, repo: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        rng = r.get("line_range") or [r["line_number"]]
        out.append(_make("bandit", f"{r['test_id']}:{r['test_name']}", repo, r["filename"], r["line_number"],
                         max(rng), Severity[_LEVEL[r["issue_severity"]]], Confidence[_LEVEL[r["issue_confidence"]]],
                         # issue_text can quote the secret (B105-B107); keep only the rule name
                         f"Bandit {r['test_id']}: {r['test_name']}", _cwes(r.get("issue_cwe")), r.get("col_offset", 0)))
    return out
