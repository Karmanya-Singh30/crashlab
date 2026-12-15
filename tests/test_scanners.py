import subprocess

import pytest

from crashlab.scanners import runner
from crashlab.scanners.adapters import (
    bandit_findings,
    gitleaks_findings,
    osv_findings,
    semgrep_findings,
)

FAKE = "AKIAFAKEFAKEFAKE1234ZZ"  # planted fake secret
REPO = "C:/snap/repo"


def test_gitleaks_never_stores_secret():
    data = [{"RuleID": "aws-access-token", "Description": "AWS key", "File": f"{REPO}/app\\cfg.py",
             "StartLine": 3, "EndLine": 3, "Secret": FAKE, "Match": f"key = {FAKE}", "Fingerprint": f"cfg:{FAKE}"}]
    fs = gitleaks_findings(data, REPO)
    assert len(fs) == 1 and fs[0].file == "app/cfg.py" and fs[0].line == 3
    assert fs[0].evidence[0].source == "gitleaks" and fs[0].cwe == ["CWE-798"]
    assert FAKE not in "".join(f.model_dump_json() for f in fs)


def test_semgrep_parser():
    d = {"results": [{"check_id": "r.subprocess-shell", "path": f"{REPO}/a.py", "start": {"line": 2, "col": 1},
                      "end": {"line": 2}, "extra": {"severity": "ERROR", "message": "m",
                                                   "metadata": {"confidence": "HIGH", "cwe": ["CWE-78: x"]}}}]}
    f = semgrep_findings(d, REPO)[0]
    assert (f.file, f.severity.value, f.cwe, f.category) == ("a.py", "high", ["CWE-78"], "command-injection")


def test_bandit_parser():
    d = {"results": [{"test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
                      "filename": f"{REPO}/b.py", "line_number": 5, "line_range": [5, 6],
                      "issue_severity": "HIGH", "issue_confidence": "HIGH", "issue_text": "t",
                      "issue_cwe": {"id": 78}, "col_offset": 0}]}
    f = bandit_findings(d, REPO)[0]
    assert (f.file, f.end_line, f.cwe) == ("b.py", 6, ["CWE-78"])


def test_osv_parser():
    d = {"results": [{"source": {"path": f"{REPO}/req/poetry.lock"}, "packages": [{
        "package": {"name": "x", "version": "1.0", "ecosystem": "PyPI"},
        "vulnerabilities": [{"id": "GHSA-1", "aliases": ["CVE-2020-1"], "summary": "bad"}],
        "groups": [{"ids": ["GHSA-1"], "max_severity": "9.8"}]}]}]}
    f = osv_findings(d, REPO)[0]
    assert (f.file, f.line, f.cve, f.severity.value) == ("req/poetry.lock", 1, ["CVE-2020-1"], "critical")


def _fake_find(monkeypatch, exe="x"):
    monkeypatch.setattr(runner, "find", lambda n: exe)


def test_missing_binary(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "find", lambda n: None)
    r = runner.run_scanners(tmp_path, names=("bandit", "gitleaks", "osv"))
    assert set(r.errors) == {"bandit", "gitleaks", "osv"} and "not found" in r.errors["bandit"]


def test_timeout(monkeypatch, tmp_path):
    _fake_find(monkeypatch)

    def boom(*a, **k):
        raise subprocess.TimeoutExpired("x", 1)
    monkeypatch.setattr(subprocess, "run", boom)
    assert "timed out" in runner.run_scanners(tmp_path, names=("bandit",)).errors["bandit"]


def test_bad_json_and_exit(monkeypatch, tmp_path):
    _fake_find(monkeypatch)
    out = {"rc": 0, "stdout": "not json"}
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, out["rc"], out["stdout"], "err"))
    assert "bad JSON" in runner.run_scanners(tmp_path, names=("bandit",)).errors["bandit"]
    out["rc"] = 2
    assert "exit 2" in runner.run_scanners(tmp_path, names=("osv",)).errors["osv"]


def test_gitleaks_error_hides_stderr(monkeypatch, tmp_path):
    _fake_find(monkeypatch)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 3, "", FAKE))
    e = runner.run_scanners(tmp_path, names=("gitleaks",)).errors["gitleaks"]
    assert FAKE not in e


def test_semgrep_without_rules_is_clear_error(tmp_path):
    e = runner.run_scanners(tmp_path, names=("semgrep",), rules_dir=tmp_path / "missing").errors["semgrep"]
    assert "rules directory missing" in e


@pytest.mark.skipif(not runner.DEFAULT_SEMGREP_RULES.is_dir(), reason="rules not fetched: run scripts/fetch_rules.py")
def test_semgrep_live_vendored_rules_find_command_injection(tmp_path):
    # live run of the vendored python rules; needs semgrep on PATH or tools/bin
    (tmp_path / "app.py").write_text('import os\n\ndef run(cmd):\n    os.system("ls " + cmd)\n')
    r = runner.run_scanners(tmp_path, names=("semgrep",))
    assert r.errors == {}
    assert any(f.category == "command-injection" and f.file == "app.py" for f in r.findings)


def test_runner_ok_path(monkeypatch, tmp_path):
    _fake_find(monkeypatch)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, '{"results": []}', ""))
    r = runner.run_scanners(tmp_path, names=("bandit",))
    assert r.findings == [] and r.errors == {}


def test_bandit_message_never_carries_secret_text():
    # B105 issue_text quotes the matched string; the canary must not reach the Finding
    canary = "CANARY-PW-7f3a"
    data = {"results": [{"test_id": "B105", "test_name": "hardcoded_password_string",
                         "filename": "app.py", "line_number": 3, "line_range": [3],
                         "issue_severity": "LOW", "issue_confidence": "MEDIUM",
                         "issue_text": f"Possible hardcoded password: '{canary}'", "issue_cwe": {"id": 259}}]}
    out = bandit_findings(data, "/repo")
    assert out and all(canary not in f.model_dump_json() for f in out)
