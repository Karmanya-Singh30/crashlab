from crashlab.engines import Ctx
from crashlab.engines.architecture import analyse
from crashlab.findings import Confidence, Evidence, Finding, Severity
from crashlab.graph import build_graph


def _finding(file: str, sev: Severity) -> Finding:
    ev = Evidence(source="t", rule_id="r", severity=sev, confidence=Confidence.high)
    return Finding(id="x", severity=sev, confidence=Confidence.high, file=file, line=1, evidence=[ev])


def test_architecture(tmp_path):
    p = tmp_path / "pkg"
    p.mkdir()
    (p / "__init__.py").write_text("")
    (p / "a.py").write_text("from pkg import b\nimport requests\n")
    (p / "b.py").write_text("from pkg import a\n")
    (p / "core.py").write_text("")
    for n in "xyz":
        (p / f"{n}.py").write_text("from pkg import core\n")
    (tmp_path / "lonely.py").write_text("x = 1\n")
    g = build_graph(tmp_path)
    r = analyse(Ctx(tmp_path, g, [_finding("pkg/core.py", Severity.high)]))
    t = {(i.title.split(" (")[0].split(":")[0], i.path) for i in r.items}
    assert r.metrics["cycles"] == 1
    assert r.metrics["max_fan_in"] >= 3
    assert r.metrics["max_dependents"] >= 3
    assert r.metrics["external_deps"] == 1
    assert ("Dependency cycle of 2 modules", "pkg/a.py") in t
    assert ("Possible single point of failure", "pkg/core.py") in t
    assert ("Orphan module", "lonely.py") in t
    assert ("Findings hotspot", "pkg/core.py") in t
    assert r.items[0].severity in ("high", "medium")


def test_info_only_file_is_not_a_hotspot(tmp_path):
    (tmp_path / "m.py").write_text("x = 1\n")
    g = build_graph(tmp_path)
    r = analyse(Ctx(repo=tmp_path, graph=g, findings=[_finding("m.py", Severity.info)]))
    assert not any(i.title.startswith("Findings hotspot") for i in r.items)
