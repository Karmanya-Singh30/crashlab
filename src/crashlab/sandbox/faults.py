"""Fault injection: re-run the repo's tests in the L1 sandbox with one fault at a time. MEASURED, self-reported by the target.

The plugin (assets/crashlab_faults.py) is CrashLab-owned and mounted read-only at /crashlab; it is never taken from the repo.
Limit: only the last 4 KB of pytest output is kept, so a long list of failures may be cut; counts still come from the summary line.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from crashlab.engines import MEASURED
from crashlab.sandbox.runner import Limits, SandboxResult, run_tests_with

ASSETS = Path(__file__).parent / "assets"
MOUNTS = [(ASSETS, "/crashlab")]
MODES = ("network_down", "disk_full", "slow_io", "clock_skew", "low_memory", "env_missing", "exception_in_dependency")
MAX_MODES = 6
BASE_CMD = ["python", "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider", "-rf"]  # no -x: we want every failure
_FAILED = re.compile(r"^(?:FAILED|ERROR) (\S+)", re.MULTILINE)

Runner = Callable[..., SandboxResult]


class FaultModeResult(BaseModel):
    mode: str
    verdict: Literal["resilient", "fragile", "inconclusive"]
    passed: int = 0
    failed: int = 0
    errors: int = 0
    delta_failed: int = 0
    new_failures: list[str] = Field(default_factory=list)
    exit_code: int | None = None


class FaultReport(BaseModel):
    label: str = MEASURED
    note: str = ("measured in the L1 sandbox but self-reported by the target's own test run; "
                 "exception_in_dependency is a stand-in (json/urllib raise); low_memory = 64m limit")
    baseline: FaultModeResult
    modes: list[FaultModeResult]


def failed_ids(out: str) -> set[str]:
    return set(_FAILED.findall(out))


def _usable(r: SandboxResult) -> bool:
    return not (r.timed_out or r.truncated)


def inject_faults(repo: Path, modes: list[str], runner: Runner = run_tests_with) -> FaultReport:
    if not modes or len(modes) > MAX_MODES or len(set(modes)) != len(modes) or any(m not in MODES for m in modes):
        raise ValueError(f"modes must be 1-{MAX_MODES} distinct values from: {', '.join(MODES)}")
    base = runner(repo, cmd=BASE_CMD)
    base_ids = failed_ids(base.stdout_tail)
    base_ok = _usable(base)

    def summarise(mode: str, r: SandboxResult, ids: set[str]) -> FaultModeResult:
        new = sorted(ids - base_ids)
        if not (base_ok and _usable(r)) or base.passed + base.failed + base.errors == 0:
            verdict = "inconclusive"
        else:
            verdict = "fragile" if new or r.failed + r.errors > base.failed + base.errors or (base.ok and not r.ok) else "resilient"
        return FaultModeResult(mode=mode, verdict=verdict, passed=r.passed, failed=r.failed, errors=r.errors,
                               delta_failed=r.failed - base.failed, new_failures=new, exit_code=r.exit_code)

    out = []
    for m in modes:
        if m == "low_memory":
            r = runner(repo, cmd=BASE_CMD, limits=Limits(memory="64m"))
        else:
            r = runner(repo, cmd=[*BASE_CMD, "-p", "crashlab_faults"], extra_ro_mounts=MOUNTS,
                       env={"CRASHLAB_FAULT": m, "PYTHONPATH": "/crashlab"})
        out.append(summarise(m, r, failed_ids(r.stdout_tail)))
    return FaultReport(baseline=summarise("baseline", base, base_ids), modes=out)
