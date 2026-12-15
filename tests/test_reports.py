import pytest
from fastapi.testclient import TestClient

from crashlab.api.app import create_app
from crashlab.findings import Alternative, Confidence, Evidence, Finding, Severity
from crashlab.reports.compare import compare
from crashlab.reports.export import portfolio_markdown
from crashlab.reports.roadmap import roadmap
from crashlab.reports.tutor import explain
from crashlab.scanners.runner import ScanResult


def F(file="a.py", line=1, sev="high", cat="shell-injection", rule="r1", **kw):
    ev = Evidence(source="semgrep", rule_id=rule, severity=Severity(sev), confidence=Confidence.high, message="m")
    return Finding(id=f"{file}{line}", severity=Severity(sev), confidence=Confidence.high, file=file, line=line,
                   category=cat, evidence=[ev], **kw)


def test_compare_line_shift_and_verdict():
    r = compare([F(line=1), F("b.py", cat="xss")], [F(line=9), F("c.py")], {"q": {"metrics": {"n": 3, "s": "x"}}},
                {"q": {"metrics": {"n": 1, "s": "y"}}})
    assert len(r.unchanged) == 1 and [f.file for f in r.fixed] == ["b.py"] and [f.file for f in r.new] == ["c.py"]
    assert [(d.metric, d.delta) for d in r.metric_deltas] == [("n", -2)]
    assert compare([F(), F("b.py")], [F()], {}, {}).verdict.startswith("fewer high-severity")
    assert compare([], [], {}, {}).verdict == "no change in findings"


def test_roadmap_order_and_cap():
    an = {"architecture": {"items": [{"title": "Dependency cycle of 2 modules", "path": "a.py"}]},
          "testing": {"items": [{"title": "No test imports m", "severity": "high", "path": "m.py"}]},
          "readiness": {"items": [{"title": "MISSING: health check", "severity": "medium"}]},
          "config_security": {"items": [{"title": "root user", "severity": "high", "path": "Dockerfile"}]}}
    steps = roadmap([F(sev="critical"), F("b.py", sev="medium")], an)
    assert [s.order for s in steps] == [1, 2, 3, 4, 5]
    assert "critical" in steps[0].title and steps[0].refs == ["a.py"]
    assert "cycle" in steps[1].title and steps[-1].title.startswith("Config")
    assert roadmap(*[[F(f"f{i}.py", cat=f"c{i}") for i in range(30)], {}]) == roadmap([F(f"f{i}.py", cat=f"c{i}") for i in range(30)], {})
    assert len(roadmap([F(f"f{i}.py", cat=f"c{i}") for i in range(30)], {})) == 15


def test_tutor_levels_and_fallback():
    f = F(alternatives=[Alternative(option="subprocess list", tradeoff="more verbose")], cwe=["CWE-78"])
    b, a = explain(f, "beginner"), explain(f, "advanced")
    assert b.title == "Shell injection" and "subprocess list" not in b.how_to_fix and "subprocess list" in a.how_to_fix
    assert "CWE-78" in a.further_reading and all("http" not in x for x in a.further_reading)
    g = explain(F(cat="odd-thing", remediation="do X", impact="bad"), "intermediate")
    assert g.how_to_fix == "do X" and g.why_it_matters == "bad" and g.further_reading == []
    with pytest.raises(ValueError):
        explain(f, "expert")


def test_export_no_excerpt_and_limits():
    md = portfolio_markdown("repo", "rid", [F()], {"q": {"title": "Quality", "label": "predicted", "summary": "S1"}},
                            roadmap([F()], {}))
    assert "Quality" in md and "predicted" in md and "S1" in md and "## Limits" in md and "nothing was run" in md


def _scan(repo):
    return ScanResult(findings=[F()], errors={})


def test_api(tmp_path):
    import io
    import zipfile
    c = TestClient(create_app(tmp_path / "d", scan=_scan), base_url="http://127.0.0.1")
    b = io.BytesIO()
    zipfile.ZipFile(b, "w").writestr("a.py", "print(1)\n")
    ids = []
    for _ in range(2):
        i = c.post("/imports", files={"file": ("r.zip", b.getvalue(), "application/zip")}).json()["import_id"]
        ids.append(c.post("/runs", json={"import_id": i}).json()["run_id"])
    r = ids[0]
    assert isinstance(c.get(f"/runs/{r}/roadmap").json(), list)
    assert c.get(f"/runs/{r}/tutor/0?level=advanced").json()["level"] == "advanced"
    assert c.get(f"/runs/{r}/tutor/0?level=x").status_code == 422
    assert c.get(f"/runs/{r}/tutor/9").status_code == 404
    cmp = c.get(f"/compare?before={ids[0]}&after={ids[1]}")
    assert cmp.status_code == 200 and len(cmp.json()["unchanged"]) == 1
    assert c.get(f"/compare?before={r}&after={'0' * 32}").status_code == 404
    rep = c.get(f"/runs/{r}/report.md")
    assert rep.headers["content-type"].startswith("text/markdown") and "## Roadmap" in rep.text


def test_compare_caveat_and_report_scanner_errors():
    r = compare([F()], [], {}, {}, {}, {"semgrep": "rules missing"})
    assert r.fixed and any("semgrep" in c and "fixed" in c for c in r.caveats)
    assert compare([F()], [F()], {}, {}, {"a": "x"}, {"a": "x"}).caveats == []
    md = portfolio_markdown("repo", "rid", [], {}, [], {"semgrep": "rules missing"})
    assert "## Scanner errors" in md and "semgrep" in md


def test_normalise_demotes_test_code_and_style_rules_but_not_secrets():
    from crashlab.core.normalise import normalise
    from crashlab.findings import Confidence, Evidence, Finding, Severity

    def mk(file, rule, src="semgrep", sev=Severity.medium, line=1):
        return Finding(id=f"{file}{rule}", severity=sev, confidence=Confidence.medium, file=file, line=line,
                       category="x", evidence=[Evidence(source=src, rule_id=rule, severity=sev, confidence=Confidence.medium)])
    out = {f.file: f for f in normalise([
        mk("pkg/tests/test_a.py", "B101:assert_used", "bandit"),
        mk("app/x.py", "rules.semgrep.python.requests.best-practice.use-timeout"),
        mk("app/y.py", "B101:assert_used", "bandit"),
        mk("tests/key.txt", "aws-key", "gitleaks", Severity.high),
    ])}
    assert out["pkg/tests/test_a.py"].severity == Severity.info and "test code" in out["pkg/tests/test_a.py"].note
    assert out["app/x.py"].severity == Severity.info
    assert out["app/y.py"].severity == Severity.medium and out["app/y.py"].note == ""
    assert out["tests/key.txt"].severity == Severity.high
