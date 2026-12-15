import asyncio
import io
import zipfile

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from crashlab.api.app import _Guard, create_app
from crashlab.findings import Confidence, Evidence, Finding, Severity
from crashlab.ingest.core import Limits
from crashlab.scanners.runner import ScanResult


def _zip(files: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
    return b.getvalue()


def _fake_scan(repo):
    ev = Evidence(source="semgrep", rule_id="r1", severity=Severity.high, confidence=Confidence.high, message="m")
    f = Finding(id="x", severity=Severity.high, confidence=Confidence.high, file="a.py", line=1, evidence=[ev])
    return ScanResult(findings=[f], errors={"osv": "offline"})


def _client(tmp_path, **kw):
    return TestClient(create_app(tmp_path / "data", scan=_fake_scan, **kw), base_url="http://127.0.0.1")


def _up(c, data, name="r.zip"):
    return c.post("/imports", files={"file": (name, data, "application/zip")})


def test_normal_flow(tmp_path):
    c = _client(tmp_path)
    r = _up(c, _zip({"a.py": b"print(1)\n"}))
    assert r.status_code == 201 and r.json()["file_count"] == 1
    assert str(tmp_path) not in r.text
    run = c.post("/runs", json={"import_id": r.json()["import_id"]})
    assert run.status_code == 201
    rid = run.json()["run_id"]
    st = c.get(f"/runs/{rid}").json()
    assert st["status"] == "done" and st["scanner_errors"] == {"osv": "offline"}
    fs = c.get(f"/runs/{rid}/findings").json()
    assert len(fs) == 1 and fs[0]["file"] == "a.py"
    ev = c.get(f"/runs/{rid}/evidence/0").json()
    assert ev["evidence"][0]["rule_id"] == "r1"
    assert ev["excerpt"]["lines"] == ["print(1)"] and ev["excerpt"]["focus_start"] == 1
    assert c.get(f"/runs/{rid}/evidence/5").status_code == 404


def test_unknown_and_traversal_ids(tmp_path):
    c = _client(tmp_path)
    assert c.get("/runs/" + "0" * 32).status_code == 404
    assert c.get("/runs/..%2f..%2fx").status_code == 404
    assert c.post("/runs", json={"import_id": "../../etc"}).status_code == 404
    assert c.post("/runs", json={"import_id": "0" * 32}).status_code == 404


def test_cross_origin_and_rebinding_refused(tmp_path):
    c = _client(tmp_path)
    imports = tmp_path / "data" / "imports"
    z = {"file": ("r.zip", _zip({"a.py": b"x"}), "application/zip")}
    # a drive-by page (foreign Origin) must not create an import
    assert c.post("/imports", files=z, headers={"Origin": "https://evil.example"}).status_code == 403
    assert not any(imports.iterdir())
    # DNS rebinding: a foreign Host is refused even without an Origin header
    assert c.get("/runs/" + "0" * 32, headers={"Host": "evil.example:8000"}).status_code == 403
    # the web proxy's own origin is allowed
    assert c.post("/imports", files=z, headers={"Origin": "http://127.0.0.1:5173"}).status_code == 201


def test_streamed_body_over_cap_refused(tmp_path):
    c = _client(tmp_path, limits=Limits(max_total_bytes=100 * 1024))

    def body():  # valid multipart, 3.2 MB file part, no Content-Length
        yield b'--x\r\nContent-Disposition: form-data; name="file"; filename="r.zip"\r\n'
        yield b"Content-Type: application/zip\r\n\r\n"
        for _ in range(50):
            yield b"0" * 64 * 1024
        yield b"\r\n--x--\r\n"

    r = c.post("/imports", content=body(), headers={"content-type": "multipart/form-data; boundary=x"})
    assert r.status_code == 413
    assert not any((tmp_path / "data" / "imports").iterdir())


def test_guard_stops_reading_at_cap():
    # The guard itself, as an ASGI app: how many socket reads happen before it stops (M1).
    pulled = []

    async def receive():
        pulled.append(1)
        return {"type": "http.request", "body": b"0" * 65536, "more_body": len(pulled) < 50}

    async def inner(scope, receive, send):  # an app that drains the whole body
        while (await receive()).get("more_body"):
            pass

    async def send(msg):
        pass

    guard = _Guard(inner, max_body=100 * 1024, origins=frozenset())
    scope = {"type": "http", "headers": [(b"host", b"127.0.0.1")]}
    with pytest.raises(HTTPException) as e:
        asyncio.run(guard(scope, receive, send))
    assert e.value.status_code == 413
    assert len(pulled) <= 3  # ~100 KB cap plus one chunk; an unguarded app would pull all 50


def test_imports_bounded_and_deleted_after_run(tmp_path):
    c = _client(tmp_path, max_pending=2)
    imports = tmp_path / "data" / "imports"
    ids = [_up(c, _zip({f"{i}.py": b"x"})).json()["import_id"] for i in range(3)]
    left = {p.name for p in imports.iterdir()}
    assert left == set(ids[1:])  # oldest abandoned upload evicted
    rid = c.post("/runs", json={"import_id": ids[1]})
    assert rid.status_code == 201
    assert ids[1] not in {p.name for p in imports.iterdir()}  # source removed once scanned
    assert c.post("/runs", json={"import_id": ids[1]}).status_code == 404


def test_malicious_uploads(tmp_path):
    c = _client(tmp_path, limits=Limits(max_total_bytes=1024 * 1024))
    before = {p for p in tmp_path.rglob("*")}
    # zip-slip: entry is skipped, nothing lands outside the import dir
    r = _up(c, _zip({"../../evil.py": b"x", "ok.py": b"y"}))
    assert r.status_code == 201 and r.json()["skipped"][0]["reason"] == "traversal"
    assert not (tmp_path / "evil.py").exists() and not (tmp_path.parent / "evil.py").exists()
    # not a zip -> 400
    assert _up(c, b"definitely not a zip").status_code == 400
    # oversized body -> 413 (header check and counted copy both)
    assert _up(c, b"0" * (2 * 1024 * 1024)).status_code == 413
    # zip bomb -> rejected, import dir removed
    assert _up(c, _zip({"big.txt": b"0" * (3 * 1024 * 1024)})).status_code in (413, 422)
    after = {p for p in tmp_path.rglob("*")} - before
    assert all((tmp_path / "data").resolve() in p.resolve().parents for p in after)
    assert len(list((tmp_path / "data" / "imports").iterdir())) == 1  # only the zip-slip import survived
