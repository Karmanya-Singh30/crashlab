"""Break Point: lowest memory / pids limit at which the repo's tests still pass in the L1 sandbox. MEASURED, self-reported."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel, Field

from crashlab.engines import MEASURED
from crashlab.sandbox.runner import Limits, SandboxResult, run_tests_with

MEMORY = ("512m", "256m", "128m", "64m", "32m")
PIDS = (128, 64, 32, 16)  # 16 is the Limits floor
MAX_RUNS = 10

Runner = Callable[..., SandboxResult]


class Rung(BaseModel):
    value: str
    ok: bool
    exit_code: int | None = None


class Axis(BaseModel):
    tried: list[Rung] = Field(default_factory=list)
    lowest_passing: str | None = None
    first_failing: str | None = None
    cause: str = ""


class BreakPoint(BaseModel):
    label: str = MEASURED
    note: str = "measured in the L1 sandbox; self-reported by the target. Other limits stay at their defaults."
    memory: Axis
    pids: Axis
    runs: int


def _axis(repo: Path, runner: Runner, ladder, make, memory_axis: bool) -> Axis:
    ax = Axis()
    for v in ladder:
        r = runner(repo, limits=make(v))
        ax.tried.append(Rung(value=str(v), ok=r.ok, exit_code=r.exit_code))
        if r.ok:
            ax.lowest_passing = str(v)
            continue
        ax.first_failing = str(v)
        if r.timed_out or r.truncated:
            ax.cause = "timeout or output cap, not necessarily the limit"
        elif r.exit_code == 137 and memory_axis:
            ax.cause = "exit 137: container killed, most likely out of memory (OOM kill)"
        else:
            ax.cause = f"test or process failure (exit {r.exit_code}); may be caused by the limit or a failing test"
        break
    if ax.lowest_passing is None:
        ax.cause = "failed at the highest rung: not a limit finding, tests do not pass here (see threat model: no dependencies)"
    return ax


def find_break_point(repo: Path, runner: Runner = run_tests_with) -> BreakPoint:
    mem = _axis(repo, runner, MEMORY, lambda v: Limits(memory=v), True)
    pid = _axis(repo, runner, PIDS, lambda v: Limits(pids=v), False)
    runs = len(mem.tried) + len(pid.tried)
    assert runs <= MAX_RUNS
    return BreakPoint(memory=mem, pids=pid, runs=runs)
