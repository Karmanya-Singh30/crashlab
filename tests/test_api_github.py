from fastapi.testclient import TestClient

from crashlab.api import app as api_app
from crashlab.api.app import create_app
from crashlab.findings import Confidence, Evidence, Finding, Severity
from crashlab.ingest.core import IngestError, Snapshot
from crashlab.scanners.runner import ScanResult


def _scan(repo):
    ev = Evidence(source="semgrep", rule_id="r1", severity=Severity.high, confidence=Confidence.high)
    return ScanResult(findings=[Finding(id="x", severity=Severity.high, confidence=Confidence.high,
                                        file="a.py", line=1, evidence=[ev])])


def _client(tmp_path):
    return TestClient(create_app(tmp_path / "data", scan=_scan), base_url="http://127.0.0.1")


def test_bad_url_is_refused_before_any_clone(tmp_path):
    # real import_github: URL validation runs before git, so no network is used
    c = _client(tmp_path)
    for url in ["https://evil.com/github.com/o/r", "http://github.com/o/r", "https://github.com/o/r/extra"]:
        r = c.post("/imports/github", json={"url": url})
        assert r.status_code == 400 and r.json()["detail"].startswith("rejected: bad_url")


def test_github_import_then_scan(tmp_path, monkeypatch):
    def fake_clone(url, dest, limits=None):
        assert url == "https://github.com/o/r"
        dest.mkdir(parents=True)
        (dest / "a.py").write_text("x = 1\n")
        return Snapshot(root=dest, source="github", commit_sha="a" * 40, file_count=1, bytes=6)
    monkeypatch.setattr(api_app, "import_github", fake_clone)
    c = _client(tmp_path)
    r = c.post("/imports/github", json={"url": "https://github.com/o/r"})
    assert r.status_code == 201
    body = r.json()
    assert body["commit_sha"] == "a" * 40 and body["file_count"] == 1
    assert str(tmp_path) not in r.text  # no host paths in responses
    run = c.post("/runs", json={"import_id": body["import_id"]})
    assert run.status_code == 201 and run.json()["finding_count"] == 1


def test_clone_failures_map_to_502_without_paths(tmp_path, monkeypatch):
    def failing(url, dest, limits=None):
        raise IngestError("git_failed")
    monkeypatch.setattr(api_app, "import_github", failing)
    r = _client(tmp_path).post("/imports/github", json={"url": "https://github.com/o/missing"})
    assert r.status_code == 502 and r.json()["detail"] == "rejected: git_failed"
