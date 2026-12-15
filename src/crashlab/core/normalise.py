"""Normalise scanner Findings: dedup (T4 spike rules, strategy "full") then apply final ratings."""
from __future__ import annotations

from crashlab.findings import SCHEMA_VERSION, Confidence, Evidence, Finding, Severity
from crashlab.spike.dedup import dedup

_SEV = list(Severity)
_CONF = list(Confidence)


def rate(evidence: list[Evidence]) -> tuple[Severity, Confidence]:
    """Severity = max over evidence. Confidence = max over evidence, +1 level when >=2 scanners agree."""
    sev = max((e.severity for e in evidence), key=_SEV.index)
    conf = max(_CONF.index(e.confidence) for e in evidence)
    conf += len({e.source for e in evidence}) > 1
    return sev, _CONF[min(conf, len(_CONF) - 1)]


_TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "specs", "e2e", "fixtures", "testdata"}
_NOISE_MARKERS = (".best-practice.", ".maintainability.")  # Semgrep style rules, not security claims


def _demotion(f: Finding) -> str:
    """Reason to cap severity at info: the finding sits in test code, or every rule behind it is a style rule."""
    parts = f.file.lower().split("/")
    name = parts[-1]
    if (set(parts[:-1]) & _TEST_DIRS or name.startswith(("test_", "tests.")) or name == "conftest.py"
            or name.endswith(("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))):
        return "test code: lowered to info (not shipped, not a runtime risk)"
    if all(any(m in e.rule_id for m in _NOISE_MARKERS) for e in f.evidence):
        return "style/best-practice rule, not a security claim: lowered to info"
    return ""


def normalise(findings: list[Finding]) -> list[Finding]:
    """Dedup per repo (caller passes one repo's findings), then rate each from its evidence."""
    out = []
    for f in dedup(findings, "full"):
        sev, conf = rate(f.evidence)
        why = _demotion(f)
        # Gitleaks hits are never demoted: a real key committed under tests/ is still leaked.
        if why and not any(e.source == "gitleaks" for e in f.evidence):
            sev, f = Severity.info, f.model_copy(update={"note": why})
        out.append(f.model_copy(update={"severity": sev, "confidence": conf, "schema_version": SCHEMA_VERSION}))
    return out
