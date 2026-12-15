from crashlab.findings import Confidence, Severity
from crashlab.spike.adapters import bandit_findings, semgrep_findings
from crashlab.spike.dedup import cross_pairs, dedup

SG = {"results": [{
    "check_id": "x.debug-enabled", "path": "repo\\app.py", "start": {"line": 10, "col": 1}, "end": {"line": 10},
    "extra": {"severity": "WARNING", "message": "m", "metadata": {"cwe": ["CWE-489: Debug"], "confidence": "HIGH"}},
}]}
BD = {"results": [{
    "test_id": "B201", "test_name": "flask_debug_true", "filename": "repo\\app.py", "line_number": 11,
    "line_range": [11], "issue_severity": "HIGH", "issue_confidence": "MEDIUM", "issue_text": "t",
    "issue_cwe": {"id": 94}, "col_offset": 0,
}]}


def two():
    return semgrep_findings(SG, "repo") + bandit_findings(BD, "repo")


def test_adapters_normalise():
    s, b = two()
    assert s.file == "app.py" and s.cwe == ["CWE-489"] and s.category == "debug-mode"
    assert b.cwe == ["CWE-94"] and b.severity is Severity.high


def test_merge_by_category_when_cwe_differs():
    merged = dedup(two())
    assert len(merged) == 1
    m = merged[0]
    assert m.detection_sources == ["bandit", "semgrep"] and len(m.evidence) == 2
    assert m.severity is Severity.high and m.confidence is Confidence.high  # max(high, medium) = high


def test_far_lines_and_baselines():
    s, b = two()
    far = b.model_copy(update={"line": 30, "end_line": 30})
    assert cross_pairs([s, far], "full") == []
    assert len(cross_pairs([s, far], "naive")) == 0
    assert len(cross_pairs([s, far], "cwe")) == 1  # same category, any line


def test_same_scanner_never_merged():
    s, _ = two()
    twin = s.model_copy(update={"id": "other"})
    assert len(dedup([s, twin])) == 2
