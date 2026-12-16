import time

import pytest
from test_verify import _client, _run  # same fake-scanner client the verify tests use

from crashlab.api import app as appmod
from crashlab.sandbox.profile import Profile


def _wait(c, job_id):
    for _ in range(200):
        j = c.get(f"/jobs/{job_id}").json()
        if j["status"] != "running":
            return j
        time.sleep(0.02)
    pytest.fail("job never finished")


def test_background_run_returns_job_then_result(tmp_path, monkeypatch):
    monkeypatch.setenv("CRASHLAB_SANDBOX", "1")
    c = _client(tmp_path)
    import io
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.py", "x = eval(s)\n")
    iid = c.post("/imports", files={"file": ("r.zip", b.getvalue(), "application/zip")}).json()["import_id"]
    r = c.post("/runs?background=true", json={"import_id": iid})
    assert r.status_code == 202 and r.json()["status"] == "running"
    j = _wait(c, r.json()["job_id"])
    assert j["status"] == "done" and j["result"]["finding_count"] == 1
    assert c.get(f"/runs/{j['result']['run_id']}").status_code == 200  # the run was really saved
    assert c.get("/jobs/nope").status_code == 404


def test_background_sandbox_job_result_error_and_busy(tmp_path, monkeypatch):
    monkeypatch.setenv("CRASHLAB_SANDBOX", "1")
    monkeypatch.setattr(appmod, "docker_available", lambda: True)
    c = _client(tmp_path)
    rid = _run(c)
    prof = Profile(note="x")
    monkeypatch.setattr(appmod, "profile_run", lambda repo: prof)
    j = _wait(c, c.post(f"/runs/{rid}/profile?background=true").json()["job_id"])
    assert j["status"] == "done" and j["result"]["note"] == "x"

    def boom(repo):
        raise RuntimeError("daemon gone")
    monkeypatch.setattr(appmod, "profile_run", boom)
    j = _wait(c, c.post(f"/runs/{rid}/profile?background=true").json()["job_id"])
    assert j["status"] == "error" and j["status_code"] == 500 and "daemon gone" in j["error"]
    assert not appmod._SANDBOX_LOCK.locked()  # released by the worker even on failure

    assert appmod._SANDBOX_LOCK.acquire(blocking=False)
    try:
        assert c.post(f"/runs/{rid}/profile?background=true").status_code == 409  # busy is immediate, no job
    finally:
        appmod._SANDBOX_LOCK.release()


def test_hung_job_times_out_and_frees_the_sandbox(tmp_path, monkeypatch):
    import threading
    monkeypatch.setenv("CRASHLAB_SANDBOX", "1")
    monkeypatch.setattr(appmod, "docker_available", lambda: True)
    monkeypatch.setattr(appmod, "JOB_TIMEOUT", 0.2)
    c = _client(tmp_path)
    rid = _run(c)
    gate = threading.Event()
    monkeypatch.setattr(appmod, "profile_run", lambda repo: gate.wait(5) or Profile(note="late"))
    j = _wait(c, c.post(f"/runs/{rid}/profile?background=true").json()["job_id"])
    assert j["status"] == "error" and j["status_code"] == 504
    monkeypatch.setattr(appmod, "profile_run", lambda repo: Profile(note="ok"))
    j = _wait(c, c.post(f"/runs/{rid}/profile?background=true").json()["job_id"])  # lock was released: not 409
    assert j["status"] == "done"
    gate.set()
