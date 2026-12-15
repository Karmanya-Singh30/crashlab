from crashlab.core.normalise import normalise, rate
from crashlab.core.store import connect, load_run, save_run
from crashlab.findings import Confidence, Evidence, Finding, Severity
from crashlab.spike.adapters import bandit_findings, semgrep_findings

SG = {"results": [{
    "check_id": "x.debug-enabled", "path": "repo\\app.py", "start": {"line": 10, "col": 1}, "end": {"line": 10},
    "extra": {"severity": "WARNING", "message": "m", "metadata": {"cwe": ["CWE-489: Debug"], "confidence": "HIGH"}},
}]}
BD = {"results": [{
    "test_id": "B201", "test_name": "flask_debug_true", "filename": "repo\\app.py", "line_number": 11,
    "line_range": [11], "issue_severity": "HIGH", "issue_confidence": "MEDIUM", "issue_text": "t",
    "issue_cwe": {"id": 94}, "col_offset": 0,
}]}


def ev(source="a", sev=Severity.low, conf=Confidence.low):
    return Evidence(source=source, rule_id="r", severity=sev, confidence=conf)


def test_rate_severity_is_max():
    assert rate([ev("a", Severity.low), ev("b", Severity.high)])[0] is Severity.high


def test_rate_confidence_max_plus_one_when_two_scanners():
    assert rate([ev("a", conf=Confidence.low), ev("b", conf=Confidence.medium)])[1] is Confidence.high


def test_rate_single_scanner_no_bump():
    assert rate([ev("a", conf=Confidence.medium), ev("a", conf=Confidence.low)])[1] is Confidence.medium


def test_rate_confidence_capped():
    assert rate([ev("a", conf=Confidence.high), ev("b", conf=Confidence.high)])[1] is Confidence.high


def test_normalise_merges_across_scanners():
    out = normalise(semgrep_findings(SG, "repo") + bandit_findings(BD, "repo"))
    assert len(out) == 1 and out[0].detection_sources == ["bandit", "semgrep"] and len(out[0].evidence) == 2


def test_normalise_keeps_distant_and_same_scanner_apart():
    s = semgrep_findings(SG, "repo")[0]
    far = s.model_copy(update={"id": "x", "line": 90, "end_line": 90})
    twin = s.model_copy(update={"id": "y"})
    assert len(normalise([s, far, twin])) == 3


def test_store_round_trip():
    out = normalise(semgrep_findings(SG, "repo") + bandit_findings(BD, "repo"))
    db = connect()
    rid = save_run(db, "repo", out, {"osv-scanner": "missing"})
    loaded, errors = load_run(db, rid)
    assert loaded == out and all(isinstance(f, Finding) for f in loaded)
    assert errors == {"osv-scanner": "missing"}
