import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_verify import _client, _run

from crashlab.api import app as appmod
from crashlab.engines import MEASURED
from crashlab.sandbox import Limits, build_command, docker_available, run_tests
from crashlab.sandbox.breakpoint import find_break_point
from crashlab.sandbox.faults import ASSETS, MODES, inject_faults
from crashlab.sandbox.profile import parse_profile, profile_run
from crashlab.sandbox.replay import replay_failure, valid_test_id
from crashlab.sandbox.runner import SandboxResult


def R(ok=True, failed=0, passed=3, out="", code=None, **kw):
    return SandboxResult(ok=ok, failed=failed, passed=passed, stdout_tail=out, exit_code=code if code is not None else (0 if ok else 1), **kw)


# --- runner extension -------------------------------------------------------
def test_argv_keeps_mandatory_flags_with_ro_mount():
    a = build_command(Path("/tmp/r"), "python:3.12-slim", ["x"], Limits(), "n", None,
                      [(Path("/a/assets"), "/crashlab")], {"CRASHLAB_FAULT": "slow_io", "PYTHONPATH": "/crashlab"})
    for flag in ("--network", "none", "--read-only", "--cap-drop", "ALL", "no-new-privileges", "--user", "65534:65534"):
        assert flag in a
    assert f"type=bind,source={Path('/a/assets')},target=/crashlab,readonly" in a
    assert f"type=bind,source={Path('/tmp/r')},target=/work,readonly" in a
    assert "CRASHLAB_FAULT=slow_io" in a and a.index("--mount") < a.index("-w")


@pytest.mark.parametrize("env", [{"PATH": "/x"}, {"LD_PRELOAD": "x"}, {"CRASHLAB_X": "a b"}, {"PYTHONPATH": "$(id)"}, {"crashlab_x": "1"}])
def test_env_whitelist_rejects(env):
    with pytest.raises(ValueError):
        build_command(Path("/tmp/r"), "python:3.12-slim", ["x"], Limits(), env=env)


@pytest.mark.parametrize("m", [(Path("/a"), "/etc"), (Path("/a"), "/crashlab/../etc"), (Path("/a,b"), "/crashlab"), (Path("/a"), "/crashlab x")])
def test_mount_rejects(m):
    with pytest.raises(ValueError):
        build_command(Path("/tmp/r"), "python:3.12-slim", ["x"], Limits(), extra_ro_mounts=[m])


# --- faults -----------------------------------------------------------------
def test_inject_faults_fragile_and_resilient():
    calls = []

    def runner(repo, **kw):
        calls.append(kw)
        if kw.get("env", {}).get("CRASHLAB_FAULT") == "network_down":
            return R(ok=False, failed=1, passed=2, out="FAILED t.py::test_net - OSError\n")
        return R()

    rep = inject_faults(Path("."), ["network_down", "clock_skew", "low_memory"], runner)
    by = {m.mode: m for m in rep.modes}
    assert by["network_down"].verdict == "fragile" and by["network_down"].new_failures == ["t.py::test_net"]
    assert by["clock_skew"].verdict == "resilient" and by["low_memory"].verdict == "resilient"
    assert calls[3]["limits"].memory == "64m" and "env" not in calls[3]
    assert calls[1]["extra_ro_mounts"][0][1] == "/crashlab" and rep.label == MEASURED


def test_inject_faults_preexisting_failure_not_new_and_inconclusive():
    out = "FAILED t.py::test_old - x\n"
    rep = inject_faults(Path("."), ["slow_io"], lambda repo, **kw: R(ok=False, failed=1, out=out))
    assert rep.modes[0].verdict == "resilient" and rep.modes[0].new_failures == []
    rep = inject_faults(Path("."), ["slow_io"], lambda repo, **kw: R(ok=False, timed_out=True))
    assert rep.modes[0].verdict == "inconclusive"


@pytest.mark.parametrize("modes", [[], ["nope"], ["slow_io", "slow_io"], list(MODES[:5]) + ["slow_io", "x"], list(MODES)])
def test_inject_faults_validation(modes):
    with pytest.raises(ValueError):
        inject_faults(Path("."), modes, lambda *a, **k: R())


# --- plugin, really run under host pytest on a tmp repo ---------------------
def _host(tmp_path, mode, body):
    (tmp_path / "test_x.py").write_text(body)
    env = {**os.environ, "CRASHLAB_FAULT": mode, "PYTHONPATH": str(ASSETS), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "crashlab_faults",
                           "--rootdir", str(tmp_path), "-c", os.devnull, str(tmp_path)],
                          cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, check=False)


def test_plugin_network_down(tmp_path):
    r = _host(tmp_path, "network_down", "import socket\ndef test_a():\n    socket.socket().connect(('127.0.0.1', 9))\n")
    assert r.returncode == 1 and "crashlab fault: network_down" in r.stdout


def test_plugin_clock_skew(tmp_path):
    r = _host(tmp_path, "clock_skew", "import time\ndef test_a():\n    assert time.time() > time.monotonic() + 86400 * 365\n")
    assert r.returncode == 0, r.stdout  # skewed epoch is far past monotonic base; plugin loaded and ran


# --- breakpoint -------------------------------------------------------------
def test_breakpoint_stops_and_notes_oom():
    seen = []

    def runner(repo, limits):
        seen.append(limits)
        if limits.memory == "64m":
            return R(ok=False, code=137)
        return R()

    bp = find_break_point(Path("."), runner)
    assert bp.memory.lowest_passing == "128m" and bp.memory.first_failing == "64m" and "OOM" in bp.memory.cause
    assert bp.pids.lowest_passing == "16" and bp.pids.first_failing is None
    assert bp.runs == len(seen) == 4 + 4


def test_breakpoint_failing_at_top_is_not_a_limit_finding():
    bp = find_break_point(Path("."), lambda repo, limits: R(ok=False))
    assert bp.memory.lowest_passing is None and "not a limit finding" in bp.memory.cause and bp.runs == 2


# --- replay -----------------------------------------------------------------
@pytest.mark.parametrize("bad", ["--rootdir=/", "; rm -rf /", "../..", "a.py::t; rm", "-x.py::t", "a.py::t b", "a.py", "../a.py::t", "a.py::t\n", ""])
def test_replay_rejects_bad_ids(bad):
    assert not valid_test_id(bad)
    with pytest.raises(ValueError):
        replay_failure(Path("."), bad, runner=lambda *a, **k: R())


def test_replay_accepts_and_classifies():
    assert valid_test_id("tests/test_a.py::TestX::test_y[1-a,b]")
    it = iter([R(ok=False), R(), R(ok=False)])
    seen = []

    def runner(repo, cmd, env):
        seen.append((cmd, env))
        return next(it)

    r = replay_failure(Path("."), "t/test_a.py::test_b", 3, runner)
    assert r.verdict == "flaky" and (r.passes, r.fails) == (1, 2)
    assert seen[0][1] == {"PYTHONHASHSEED": "0"} and "no:randomly" in seen[0][0] and seen[0][0][-1] == "t/test_a.py::test_b"
    assert replay_failure(Path("."), "a.py::t", 2, lambda *a, **k: R(ok=False)).verdict == "deterministic"
    assert replay_failure(Path("."), "a.py::t", 2, lambda *a, **k: R()).verdict == "not-reproduced"
    assert replay_failure(Path("."), "a.py::t", 1, lambda *a, **k: R(ok=False, code=4)).verdict == "inconclusive"
    with pytest.raises(ValueError):
        replay_failure(Path("."), "a.py::t", 6, lambda *a, **k: R())


# --- profile ----------------------------------------------------------------
def test_profile_uses_last_nonce_line_and_rejects_forgery():
    n = "abc123"
    good = f'{n} {{"wall_s": 1.5, "cpu_s": 1.0, "max_rss_kb": 2048}}'
    out = f'{n} {{"wall_s": 0, "cpu_s": 0, "max_rss_kb": 1}}\nnoise\n{good}'
    assert parse_profile(out, n)["max_rss_kb"] == 2048
    assert parse_profile('guess {"wall_s": 1, "cpu_s": 1, "max_rss_kb": 1}', n) is None
    assert parse_profile(f'{n} {{"wall_s": -1, "cpu_s": 1, "max_rss_kb": 1}}', n) is None
    assert parse_profile(f'{n} {{"wall_s": NaN, "cpu_s": 1, "max_rss_kb": 1}}', n) is None
    assert parse_profile(f"{n} not json", n) is None

    def runner(repo, cmd, extra_ro_mounts, env):
        assert env["CRASHLAB_NONCE"] and cmd[1] == "/crashlab/crashlab_profile.py"
        return R(out=f'{env["CRASHLAB_NONCE"]} {{"wall_s": 2, "cpu_s": 1, "max_rss_kb": 99}}')

    p = profile_run(Path("."), runner)
    assert p.ok and p.max_rss_kb == 99 and p.self_reported and p.label == MEASURED
    assert profile_run(Path("."), lambda *a, **k: R(out="forged")).max_rss_kb is None


# --- API lock + gate --------------------------------------------------------
def test_api_lock_busy_and_validation(tmp_path, monkeypatch):
    monkeypatch.setenv("CRASHLAB_SANDBOX", "1")
    monkeypatch.setattr(appmod, "docker_available", lambda: True)
    c: TestClient = _client(tmp_path)
    rid = _run(c)
    assert c.post(f"/runs/{rid}/faults", json={"modes": ["bogus"]}).status_code == 422
    assert c.post(f"/runs/{rid}/replay", json={"test_id": "--rootdir=/"}).status_code == 422
    assert c.post(f"/runs/{rid}/replay", json={"test_id": "a.py::t", "runs": 9}).status_code == 422
    assert appmod._SANDBOX_LOCK.acquire(blocking=False)
    try:
        for path, body in [("faults", {"modes": ["slow_io"]}), ("breakpoint", None), ("profile", None),
                           ("replay", {"test_id": "a.py::t"}), ("arena", {"candidates": []}),
                           ("verify-whatif", {"change": {"kind": "delete_file", "path": "a.py"}})]:
            r = c.post(f"/runs/{rid}/{path}", json=body)
            assert r.status_code == 409 and r.json()["detail"] == "sandbox busy", path
    finally:
        appmod._SANDBOX_LOCK.release()


def test_api_disabled_409(tmp_path, monkeypatch):
    monkeypatch.delenv("CRASHLAB_SANDBOX", raising=False)
    c = _client(tmp_path)
    rid = _run(c)
    for path, body in [("faults", {"modes": ["slow_io"]}), ("breakpoint", None), ("profile", None), ("replay", {"test_id": "a.py::t"})]:
        assert c.post(f"/runs/{rid}/{path}", json=body).status_code == 409


@pytest.mark.skipif(not docker_available(), reason="docker not available")
def test_live_profile_and_fault(tmp_path):
    (tmp_path / "test_a.py").write_text("import socket\ndef test_a():\n    socket.socket().connect(('127.0.0.1', 9))\n")
    rep = inject_faults(tmp_path, ["slow_io"], run_tests)
    assert rep.label == MEASURED and rep.baseline.failed == 1


def test_no_tests_ran_is_inconclusive_not_resilient():
    rep = inject_faults(Path("."), ["slow_io"], lambda repo, **kw: R(ok=False, passed=0, failed=0, errors=0))
    assert rep.modes[0].verdict == "inconclusive"
