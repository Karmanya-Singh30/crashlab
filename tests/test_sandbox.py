import io
import os
import subprocess

import pytest

from crashlab.engines import MEASURED
from crashlab.sandbox import Limits, build_command, docker_available, run_tests, runner

CMD = ["python", "-m", "pytest"]


def _argv(repo="/tmp/r"):
    return build_command(repo, "img:1", CMD, Limits())  # type: ignore[arg-type]


def test_mandatory_flags():
    a = _argv()
    for flag in ["--rm", "--pull", "--log-driver", "--read-only", "--cap-drop", "--pids-limit", "--memory", "--cpus"]:
        assert flag in a
    assert a[a.index("--network") + 1] == "none"
    assert a[a.index("--user") + 1] == "65534:65534"
    assert a[a.index("--security-opt") + 1] == "no-new-privileges"
    assert a[a.index("--cap-drop") + 1] == "ALL"
    assert a[a.index("--tmpfs") + 1] == "/tmp:rw,noexec,nosuid,size=64m"
    assert a[a.index("--memory") + 1] == a[a.index("--memory-swap") + 1]
    assert a[a.index("--name") + 1].startswith("crashlab-")
    assert a[a.index("--pull") + 1] == "never" and a[a.index("--log-driver") + 1] == "none"
    assert a[a.index("--mount") + 1] == "type=bind,source=/tmp/r,target=/work,readonly"
    assert a[a.index("-w") + 1] == "/work" and a[-4] == "img:1"


def test_forbidden_flags_absent():
    a = " ".join(_argv())
    for bad in ["--privileged", "docker.sock", "--network host", "--env-file", "--volumes-from"]:
        assert bad not in a
    assert " -v " not in a and a.count("--mount") == 1
    envs = [x for i, x in enumerate(_argv()) if i and _argv()[i - 1] == "--env"]
    assert all(e.split("=")[0] in runner.ENV_WHITELIST for e in envs)


def test_unique_names():
    assert _argv()[_argv().index("--name") + 1] != _argv()[_argv().index("--name") + 1]


def test_metachar_path_single_element():
    p = "/tmp/my repo; rm -rf $HOME `x` && y"
    a = _argv(p)
    assert f"type=bind,source={p},target=/work,readonly" in a


def test_validation():
    with pytest.raises(ValueError):
        build_command("/r", "--privileged", CMD, Limits())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        build_command("/r", "img", CMD, Limits(), digest="latest")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        build_command("/a,b", "img", CMD, Limits())  # type: ignore[arg-type]
    for bad in [{"pids": 0}, {"memory": "lots"}, {"cpus": 0}, {"cpus": 99}]:
        with pytest.raises(ValueError):
            Limits(**bad)


def test_digest_pin():
    d = "sha256:" + "a" * 64
    a = build_command("/r", "img:1", CMD, Limits(), digest=d)  # type: ignore[arg-type]
    assert f"img:1@{d}" in a


def test_redaction():
    t = "ok token=abc123 ghp_" + "a" * 30 + " AKIA" + "A" * 16 + " fine"
    r = runner.redact(t)
    assert "abc123" not in r and "ghp_" not in r and "AKIAAAAA" not in r and "fine" in r


def test_tail_is_4kb():
    assert len(runner._tail("x" * 10000)) == 4096


def test_parse_summary():
    assert runner.parse_summary("..F\n1 failed, 2 passed in 0.10s\n") == (2, 1, 0)
    assert runner.parse_summary("2 errors in 0.05s") == (0, 0, 2)
    assert runner.parse_summary("nothing") == (0, 0, 0)


class FakeProc:
    def __init__(self, out=b"", err=b"", hang=False):
        self.stdout, self.stderr = io.BytesIO(out), io.BytesIO(err)
        self.hang, self.killed = hang, False

    def poll(self):
        return None if self.hang and not self.killed else (-9 if self.killed else 0)

    def kill(self):
        self.killed = True

    def wait(self):
        return -9 if self.killed else 0


def _patch(monkeypatch, proc):
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    def fake_popen(argv, **kw):
        calls.append(argv)
        return proc

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    monkeypatch.setattr(runner.subprocess, "Popen", fake_popen)
    return calls


def test_timeout_cleanup(monkeypatch, tmp_path):
    (tmp_path / "t.py").write_text("x=1")
    calls = _patch(monkeypatch, FakeProc(b"partial", hang=True))
    r = run_tests(tmp_path, timeout=0)
    assert r.timed_out and not r.ok and r.label == MEASURED
    assert calls[1][:3] == ["docker", "rm", "-f"] and calls[1][3] == r.container
    assert calls[-1][:3] == ["docker", "rm", "-f"]  # also in finally (M1)
    mount = calls[0][calls[0].index("--mount") + 1].split("source=")[1].split(",")[0]
    assert not os.path.exists(mount)


def test_rm_runs_on_exception(monkeypatch, tmp_path):
    calls = _patch(monkeypatch, FakeProc())
    monkeypatch.setattr(runner.time, "sleep", lambda _: None)
    monkeypatch.setattr(runner, "parse_summary", lambda _: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        run_tests(tmp_path)
    assert calls[-1][:3] == ["docker", "rm", "-f"]


def test_output_cap(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "OUTPUT_CAP", 100_000)
    big = b"x" * 500_000
    calls = _patch(monkeypatch, FakeProc(big + b"tail", hang=True))
    r = run_tests(tmp_path, timeout=30)
    assert r.truncated and not r.timed_out and not r.ok
    assert len(r.stdout_tail) <= runner.TAIL
    assert any(c[:3] == ["docker", "rm", "-f"] for c in calls[1:])


def test_passing_run(monkeypatch, tmp_path):
    _patch(monkeypatch, FakeProc(b".\n1 passed in 0.01s\n"))
    r = run_tests(tmp_path)
    assert r.ok and r.passed == 1 and not r.truncated


def test_copy_skips(tmp_path):
    src, dst = tmp_path / "s", tmp_path / "d"
    (src / ".git").mkdir(parents=True), (src / "node_modules").mkdir(), (src / "pkg" / ".venv").mkdir(parents=True)
    dst.mkdir()
    (src / ".git" / "c").write_text("x"), (src / "node_modules" / "m").write_text("x")
    (src / "pkg" / ".venv" / "v").write_text("x")
    (src / "a.py").write_text("x")
    runner._copy_repo(src, dst)
    assert sorted(p.name for p in dst.rglob("*") if p.is_file()) == ["a.py"]


@pytest.mark.skipif(os.name != "nt", reason="junctions are Windows-only")
def test_junction_not_followed(tmp_path):
    target = tmp_path / "secret"
    target.mkdir()
    (target / "id_rsa").write_text("k")
    src, dst = tmp_path / "s", tmp_path / "d"
    src.mkdir(), dst.mkdir()
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(src / "jdir"), str(target)], capture_output=True, check=False)
    if r.returncode:
        pytest.skip("cannot create junction")
    runner._copy_repo(src, dst)
    assert not list(dst.rglob("id_rsa"))


def _has_image():
    return docker_available() and subprocess.run(
        ["docker", "image", "inspect", "python:3.12-slim"], capture_output=True, check=False).returncode == 0


@pytest.mark.skipif(not _has_image(), reason="docker or python:3.12-slim not available locally")
def test_live(tmp_path):
    (tmp_path / "test_ok.py").write_text("def test_a():\n    assert 1\n")
    r = run_tests(tmp_path, timeout=90)
    assert r.ok and r.passed == 1, r
