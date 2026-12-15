import pytest
from pydantic import ValidationError

from crashlab.findings import Confidence, Evidence, Finding, Severity


def ev(src="bandit"):
    return Evidence(source=src, rule_id="B602", severity=Severity.high, confidence=Confidence.high)


def mk(**kw):
    base = {"id": "f1", "severity": Severity.high, "confidence": Confidence.high, "file": "a/b.py", "line": 3, "evidence": [ev()]}
    return Finding(**{**base, **kw})


def test_normalises_backslashes():
    assert mk(file="a\\b.py").file == "a/b.py"


@pytest.mark.parametrize("bad", ["/etc/passwd", "C:/x.py", "../x.py", "a/../../x.py"])
def test_rejects_non_relative(bad):
    with pytest.raises(ValidationError):
        mk(file=bad)


def test_requires_evidence_and_line():
    with pytest.raises(ValidationError):
        mk(evidence=[])
    with pytest.raises(ValidationError):
        mk(line=0)


def test_detection_sources_merge():
    assert mk(evidence=[ev("semgrep"), ev("bandit"), ev("bandit")]).detection_sources == ["bandit", "semgrep"]
