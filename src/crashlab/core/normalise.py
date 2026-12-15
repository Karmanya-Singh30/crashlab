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


def normalise(findings: list[Finding]) -> list[Finding]:
    """Dedup per repo (caller passes one repo's findings), then rate each from its evidence."""
    out = []
    for f in dedup(findings, "full"):
        sev, conf = rate(f.evidence)
        out.append(f.model_copy(update={"severity": sev, "confidence": conf, "schema_version": SCHEMA_VERSION}))
    return out
