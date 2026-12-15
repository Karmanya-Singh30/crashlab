"""Run scanners on a snapshot. Each scanner fails alone: errors are collected, never raised.

Limits: every subprocess has a wall-clock timeout and a stdout size cap. No OS memory cap
(shortcut: Windows has no `resource`; add a Job Object if a scanner is seen to balloon).
Only the scanners' own network use is left on (OSV looks up vulns); Semgrep rules are local only.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from crashlab.findings import Finding
from crashlab.scanners.adapters import PARSERS

BIN = Path(__file__).resolve().parents[3] / "tools" / "bin"
MAX_OUT = 200 * 1024 * 1024
NAMES = ("semgrep", "bandit", "gitleaks", "osv")


class ScannerError(Exception):
    pass


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)


def find(name: str) -> str | None:
    local = BIN / f"{name}.exe"
    return str(local) if local.exists() else shutil.which(name)


def _run(name: str, exe_name: str, args: list[str], timeout: float, ok=(0,), show_stderr=True) -> str:
    exe = find(exe_name)
    if not exe:
        raise ScannerError(f"{name}: binary '{exe_name}' not found")
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "PYTHONUTF8": "1"}
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, check=False, env=env)
    except subprocess.TimeoutExpired:
        raise ScannerError(f"{name}: timed out after {timeout}s") from None
    except OSError as e:
        raise ScannerError(f"{name}: could not start: {e}") from None
    if len(r.stdout) > MAX_OUT:
        raise ScannerError(f"{name}: output over {MAX_OUT} bytes")
    if r.returncode not in ok:
        # gitleaks stderr is withheld: log lines could carry match text
        tail = r.stderr.strip()[-300:] if show_stderr else ""
        raise ScannerError(f"{name}: exit {r.returncode} {tail}".strip())
    return r.stdout


def _json(name: str, text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ScannerError(f"{name}: bad JSON ({e.msg} at {e.pos})") from None


DEFAULT_SEMGREP_RULES = Path(__file__).resolve().parents[3] / "rules" / "semgrep" / "python"


def _semgrep(repo: Path, tmp: Path, timeout: float, rules_dir: Path | None):
    rules_dir = rules_dir or DEFAULT_SEMGREP_RULES
    if not Path(rules_dir).is_dir():
        # never fall back to a registry fetch
        raise ScannerError("semgrep: rules directory missing; the API downloads it on first start (or run scripts/fetch_rules.py), then re-scan")
    out = _run("semgrep", "semgrep", [
        "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
        "--config", str(rules_dir),  # explicit config: project .semgrep.yml is not auto-loaded
        "--x-ignore-semgrepignore-files",  # project .semgrepignore cannot hide files
        "--disable-nosem",  # repo "# nosemgrep" comments cannot hide findings
        "--timeout", "30", "--max-target-bytes", "2000000", str(repo)], timeout)
    return _json("semgrep", out)


def _bandit(repo: Path, tmp: Path, timeout: float, rules_dir):
    ini = tmp / "bandit.ini"
    ini.write_text("[bandit]\n")
    out = _run("bandit", "bandit", [
        "-r", str(repo), "-f", "json", "-q", "--exit-zero",
        "--ini", str(ini),  # explicit ini stops discovery of the project's .bandit / setup.cfg
        "--ignore-nosec"], timeout)  # project '# nosec' comments cannot hide findings
    return _json("bandit", out)


def _gitleaks(repo: Path, tmp: Path, timeout: float, rules_dir):
    cfg = tmp / "gitleaks.toml"
    cfg.write_text("[extend]\nuseDefault = true\n")
    ign = tmp / "ign"
    ign.mkdir()
    report = tmp / "gitleaks.json"
    _run("gitleaks", "gitleaks", [
        "detect", "--no-git", "--source", str(repo), "--no-banner", "--log-level", "error",
        "--redact", "--exit-code", "0",  # redact=100 in the report; leaks do not change exit code
        "--config", str(cfg),  # explicit config: project .gitleaks.toml is not used
        "--gitleaks-ignore-path", str(ign),  # empty dir: project .gitleaksignore is not used
        "--ignore-gitleaks-allow",  # 'gitleaks:allow' comments cannot hide findings
        "--max-target-megabytes", "5", "--report-format", "json", "--report-path", str(report)],
        timeout, show_stderr=False)
    if not report.exists():
        raise ScannerError("gitleaks: no report written")
    return _json("gitleaks", report.read_text(encoding="utf-8") or "[]")


def _osv(repo: Path, tmp: Path, timeout: float, rules_dir):
    cfg = tmp / "osv.toml"
    cfg.write_text("")
    out = _run("osv", "osv-scanner", [
        "scan", "source", "-r", "--format", "json", "--allow-no-lockfiles",
        "--x-plugins", "lockfile",  # lockfiles only, no SBOM/dir extractors
        "--config", str(cfg),  # override: project osv-scanner.toml is not used
        str(repo)], timeout, ok=(0, 1))  # exit 1 = vulnerabilities found
    return _json("osv", out)


_RUN = {"semgrep": _semgrep, "bandit": _bandit, "gitleaks": _gitleaks, "osv": _osv}


def run_scanners(repo: Path, names=NAMES, rules_dir: Path | None = None, timeout: float = 300) -> ScanResult:
    repo = Path(repo).resolve()
    prefix = repo.as_posix()
    res = ScanResult()
    with tempfile.TemporaryDirectory(prefix="crashlab-scan-") as t:
        for n in names:
            try:
                data = _RUN[n](repo, Path(t), timeout, rules_dir)
                res.findings += PARSERS[n](data, prefix)
            except ScannerError as e:
                res.errors[n] = str(e)
            except (KeyError, TypeError, ValueError) as e:  # JSON parsed but shape is wrong
                res.errors[n] = f"{n}: unexpected output shape ({type(e).__name__}: {e})"[:300]
    return res
