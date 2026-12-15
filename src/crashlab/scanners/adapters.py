"""Pure scanner-JSON parsers: parse(data, repo) -> list[Finding]. No binaries needed.

Semgrep and Bandit parsers live in crashlab.spike.adapters and are re-exported, not duplicated.
Gitleaks: only file, line, rule id and description are read. The report's Secret, Match and
Fingerprint fields are never touched, so a secret value cannot reach a Finding.
"""
from __future__ import annotations

import hashlib

from crashlab.findings import Confidence, Evidence, Finding, Severity
from crashlab.spike.adapters import _rel, bandit_findings, semgrep_findings

__all__ = ["PARSERS", "bandit_findings", "gitleaks_findings", "osv_findings", "semgrep_findings"]

_OSV_SEV = {"LOW": Severity.low, "MODERATE": Severity.medium, "MEDIUM": Severity.medium,
            "HIGH": Severity.high, "CRITICAL": Severity.critical}


def gitleaks_findings(data: list, repo: str) -> list[Finding]:
    out = []
    for r in data or []:
        rule, path, line = r["RuleID"], r["File"], int(r.get("StartLine") or 1)
        msg = f"Possible secret ({r.get('Description', rule)})"  # description is rule text, not the value
        fid = hashlib.sha1(f"gitleaks|{rule}|{repo}|{path}|{line}".encode()).hexdigest()[:12]
        out.append(Finding(
            id=fid, severity=Severity.high, confidence=Confidence.medium, file=_rel(path, repo), line=max(line, 1),
            end_line=max(int(r.get("EndLine") or line), 1), category="hardcoded-secret", cwe=["CWE-798"],
            evidence=[Evidence(source="gitleaks", rule_id=rule, severity=Severity.high,
                               confidence=Confidence.medium, message=msg)],
        ))
    return out


def _osv_severity(vuln: dict, group_score: str | None) -> Severity:
    if group_score:
        try:
            s = float(group_score)
            return Severity.critical if s >= 9 else Severity.high if s >= 7 else Severity.medium if s >= 4 else Severity.low
        except ValueError:
            pass
    return _OSV_SEV.get(str(vuln.get("database_specific", {}).get("severity", "")).upper(), Severity.medium)


def osv_findings(data: dict, repo: str) -> list[Finding]:
    """One finding per (lockfile, package, vulnerability). Lockfiles carry no line, so line is 1."""
    out = []
    for res in data.get("results", []):
        path = res["source"]["path"]
        for pk in res.get("packages", []):
            p = pk["package"]
            scores = {i: g.get("max_severity") for g in pk.get("groups", []) for i in g.get("ids", [])}
            for v in pk.get("vulnerabilities", []):
                sev = _osv_severity(v, scores.get(v["id"]))
                ids = [v["id"], *v.get("aliases", [])]
                cves = sorted({i for i in ids if i.startswith("CVE-")})
                msg = f"{p['name']} {p['version']} ({p.get('ecosystem', '')}): {v.get('summary', v['id'])}"
                fid = hashlib.sha1(f"osv|{v['id']}|{repo}|{path}|{p['name']}|{p['version']}".encode()).hexdigest()[:12]
                out.append(Finding(
                    id=fid, severity=sev, confidence=Confidence.high, file=_rel(path, repo), line=1,
                    category="vulnerable-dependency", cve=cves,
                    evidence=[Evidence(source="osv-scanner", rule_id=v["id"], severity=sev,
                                       confidence=Confidence.high, message=msg)],
                ))
    return out


PARSERS = {"semgrep": semgrep_findings, "bandit": bandit_findings,
           "gitleaks": gitleaks_findings, "osv": osv_findings}
