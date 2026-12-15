"""Crash Replay: re-run one failing test in fresh containers to see if it is deterministic. MEASURED, self-reported."""
from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from crashlab.engines import MEASURED
from crashlab.sandbox.runner import SandboxResult, redact, run_tests_with

MAX_RUNS = 5
# path.py::name[params]; first char alnum/_ so it can never be an option; no spaces, no shell chars
TEST_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*\.py::[A-Za-z0-9_]+(::[A-Za-z0-9_]+)*(\[[A-Za-z0-9_.,:=+/-]*\])?$")
CMD = ["python", "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider", "-p", "no:randomly"]

Runner = Callable[..., SandboxResult]


class ReplayResult(BaseModel):
    label: str = MEASURED
    note: str = "measured in the L1 sandbox; self-reported by the target. PYTHONHASHSEED=0, random-order plugin off."
    test_id: str
    verdict: Literal["deterministic", "flaky", "not-reproduced", "inconclusive"]
    runs: int
    passes: int
    fails: int
    other: int  # timeouts, output cap, id not found, collection errors
    output_tail: str = ""


def valid_test_id(test_id: str) -> bool:
    return len(test_id) <= 300 and ".." not in test_id and bool(TEST_ID_RE.fullmatch(test_id))


def replay_failure(repo: Path, test_id: str, runs: int = 3, runner: Runner = run_tests_with) -> ReplayResult:
    if not valid_test_id(test_id):
        raise ValueError("invalid test id (expected path/to/test_x.py::name[params])")
    if not 1 <= runs <= MAX_RUNS:
        raise ValueError(f"runs must be 1-{MAX_RUNS}")
    passes = fails = other = 0
    tail = ""
    for _ in range(runs):
        r = runner(repo, cmd=[*CMD, test_id], env={"PYTHONHASHSEED": "0"})
        if r.ok:
            passes += 1
        elif r.exit_code == 1 and not (r.timed_out or r.truncated):
            fails += 1
        else:
            other += 1
        if not r.ok or not tail:
            tail = redact((r.stdout_tail + r.stderr_tail)[-4096:])
    verdict = ("inconclusive" if other else "flaky" if passes and fails else "deterministic" if fails else "not-reproduced")
    return ReplayResult(test_id=test_id, verdict=verdict, runs=runs, passes=passes, fails=fails, other=other, output_tail=tail)
