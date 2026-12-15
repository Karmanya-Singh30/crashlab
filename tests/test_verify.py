import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from crashlab.api.app import create_app
from crashlab.engines import MEASURED
from crashlab.findings import Confidence, Evidence, Excerpt, Finding, Severity
from crashlab.graph.whatif import DeleteFile, RemoveDependency, UpgradeDependency
from crashlab.sandbox import (
    Candidate,
    docker_available,
    fix_arena,
    regression_test_for,
    run_tests,
    verified_what_if,
)
from crashlab.sandbox.runner import SandboxResult
from crashlab.sandbox.verify import Edit
from crashlab.scanners.runner import ScanResult


def _repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    (r / "util.py").write_text("import yaml\n\nX = 1\n")
    (r / "app.py").write_text("from util import X\nprint(X)\n")
    return r


def _fake(copy):
    """Green unless app.py's import target is gone (file deleted) or the yaml import was kept."""
    broken = not (copy / "util.py").exists()
    res = SandboxResult(ok=not broken, exit_code=1 if broken else 0, passed=0 if broken else 3, errors=1 if broken else 0,
                        stdout_tail="ERROR app.py - ModuleNotFoundError" if broken else "3 passed")
    return res


def test_delete_file_measured_and_predicted(tmp_path):
    repo = _repo(tmp_path)
    r = verified_what_if(repo, DeleteFile(kind="delete_file", path="util.py"), runner=_fake)
    assert r.label == MEASURED
    assert r.baseline.ok and not r.after.ok and r.newly_failing == 1
    assert r.prediction.direct == ["app.py"] and r.prediction_matched is True
    assert (repo / "util.py").exists()  # original untouched


def test_remove_dependency_rewrites_only_the_copy(tmp_path):
    repo = _repo(tmp_path)
    seen = []

    def runner(copy):
        seen.append((copy / "util.py").read_text())
        return SandboxResult(ok=True, exit_code=0, passed=3)

    r = verified_what_if(repo, RemoveDependency(kind="remove_dependency", name="yaml"), runner=runner)
    assert seen[0].startswith("import yaml") and seen[1].startswith("pass\n")
    assert r.newly_failing == 0 and r.verdict == "no tests broke"
    assert (repo / "util.py").read_text().startswith("import yaml")


def test_baseline_not_green_and_unsupported(tmp_path):
    repo = _repo(tmp_path)
    r = verified_what_if(repo, DeleteFile(kind="delete_file", path="util.py"),
                         runner=lambda c: SandboxResult(ok=False, errors=2))
    assert "not meaningful" in r.verdict and r.after is None
    with pytest.raises(ValueError, match="unsupported"):
        verified_what_if(repo, UpgradeDependency(kind="upgrade_dependency", name="yaml"), runner=_fake)


def test_temp_copies_cleaned(tmp_path):
    import tempfile
    repo = _repo(tmp_path)
    dirs = []
    verified_what_if(repo, DeleteFile(kind="delete_file", path="util.py"), runner=lambda c: dirs.append(c) or _fake(c))
    assert dirs and not any(d.exists() for d in dirs) and tempfile.gettempdir()


def test_arena_ranking_and_path_safety(tmp_path):
    repo = _repo(tmp_path)

    def runner(copy):
        txt = (copy / "util.py").read_text()
        if "BAD" in txt:
            return SandboxResult(ok=False, passed=1, failed=2)
        return SandboxResult(ok=True, passed=3)

    big = Candidate(id="big", edits=[Edit(path="util.py", new_content="X = 1\n" * 20)])
    small = Candidate(id="small", edits=[Edit(path="util.py", new_content="import yaml\n\nX = 2\n")])
    bad = Candidate(id="bad", edits=[Edit(path="util.py", new_content="BAD\n")])
    r = fix_arena(repo, [bad, big, small], runner=runner)
    assert [c.id for c in r.candidates] == ["small", "big", "bad"]
    assert r.candidates[2].regressed and r.candidates[2].new_failures == 2
    assert (repo / "util.py").read_text() == "import yaml\n\nX = 1\n"
    for p in ("../x.py", "/etc/passwd", "C:/x", "a/../../b"):
        with pytest.raises(ValidationError):
            Edit(path=p, new_content="")
    with pytest.raises(ValidationError):
        Edit(path="a.py", new_content="x" * (200 * 1024 + 1))
    with pytest.raises(ValueError):
        fix_arena(repo, [Candidate(id=str(i), edits=[Edit(path="a.py", new_content="")]) for i in range(9)], runner=runner)


def _finding(line_text, rule="r", category="", line=3, file="app.py"):
    ev = Evidence(source="semgrep", rule_id=rule, severity=Severity.high, confidence=Confidence.high)
    return Finding(id="f-1", severity=Severity.high, confidence=Confidence.high, file=file, line=line, category=category,
                   evidence=[ev], excerpt=Excerpt(start=line, lines=[line_text], focus_start=line, focus_end=line))


def test_regression_template():
    t = regression_test_for(_finding("subprocess.run(cmd, shell=True)"))
    assert t and t.label == "template: review before committing" and "shell" in t.pattern
    ns = {"__file__": "x"}
    compile(t.code, "t", "exec")  # valid python
    assert ns
    assert regression_test_for(_finding("print(1)")) is None


def test_regression_never_embeds_secret():
    secret = "sk-live-ABCDEF1234567890xyz"
    t = regression_test_for(_finding(f'API_KEY = "{secret}"', rule="hardcoded-secret", category="secret"))
    assert t and secret not in t.code and secret not in t.pattern and "API_KEY" in t.pattern


def _client(tmp_path):
    def scan(repo):
        return ScanResult(findings=[_finding("x = eval(s)", line=1, file="a.py")], errors={})
    return TestClient(create_app(tmp_path / "data", scan=scan), base_url="http://127.0.0.1")


def _run(c):
    import io
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.py", "x = eval(s)\n")
    iid = c.post("/imports", files={"file": ("r.zip", b.getvalue(), "application/zip")}).json()["import_id"]
    return c.post("/runs", json={"import_id": iid}).json()["run_id"]


def test_api_409_when_disabled_and_regression_endpoint(tmp_path, monkeypatch):
    monkeypatch.delenv("CRASHLAB_SANDBOX", raising=False)
    c = _client(tmp_path)
    rid = _run(c)
    r = c.post(f"/runs/{rid}/verify-whatif", json={"change": {"kind": "delete_file", "path": "a.py"}})
    assert r.status_code == 409 and "CRASHLAB_SANDBOX" in r.json()["detail"]
    r = c.post(f"/runs/{rid}/arena", json={"candidates": []})
    assert r.status_code == 409
    assert c.post("/runs/" + "0" * 32 + "/arena", json={"candidates": []}).status_code == 404
    tests = c.get(f"/runs/{rid}/regression-tests").json()
    assert len(tests) == 1 and "eval" in tests[0]["pattern"]


@pytest.mark.skipif(not docker_available(), reason="docker not available")
def test_live_docker_baseline(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "test_a.py").write_text("def test_a():\n    assert True\n")
    r = verified_what_if(repo, DeleteFile(kind="delete_file", path="test_a.py"), runner=run_tests)
    assert r.baseline.label == MEASURED


def test_regression_template_quoted_filename_is_inert():
    import ast
    evil = "a'+str(__import__('os').system('x'))+'.py"
    t = regression_test_for(_finding("subprocess.run(cmd, shell=True)", file=evil))
    assert t is not None
    calls = [n for n in ast.walk(ast.parse(t.code)) if isinstance(n, ast.Call)]
    assert not any(getattr(n.func, "id", "") == "__import__" for n in calls)
