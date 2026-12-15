"""Analysis engines. Each engine is src/crashlab/engines/<name>.py exposing `analyse(ctx) -> Result`.

Engines run once per scan, while the repo copy still exists, and their results are stored in the `analyses`
table. The web UI renders every result with one generic view, so adding an engine never touches the UI (ADR-006).
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from crashlab.findings import Finding
from crashlab.graph import Graph

STATIC = "predicted: static analysis, no code run"
MEASURED = "measured: code was run in the sandbox"
# Module names under crashlab.engines. A module that is not present yet is skipped.
ENGINES = ("quality", "architecture", "testing", "performance", "readiness", "repo_intel",
           "config_security", "aiml")


class Item(BaseModel):
    title: str
    severity: str = "info"  # critical|high|medium|low|info
    path: str = ""
    line: int | None = None
    detail: str = ""


class Result(BaseModel):
    engine: str = ""
    title: str = ""
    label: str = STATIC
    summary: str = ""
    metrics: dict[str, int | float | str] = {}
    items: list[Item] = []
    error: str = ""


@dataclass
class Ctx:
    repo: Path
    graph: Graph
    findings: list[Finding]


def run_all(ctx: Ctx, names: tuple[str, ...] = ENGINES) -> dict[str, Result]:
    """Run every engine; one failing engine is recorded as an error and never stops the others."""
    out: dict[str, Result] = {}
    for name in names:
        try:
            mod = importlib.import_module(f"crashlab.engines.{name}")
        except ModuleNotFoundError as e:
            if e.name == f"crashlab.engines.{name}":
                continue
            out[name] = Result(engine=name, title=name, error=f"engine import failed: {e}")
            continue
        try:
            res = mod.analyse(ctx)
            res.engine = name
            out[name] = res
        except Exception as e:  # noqa: BLE001 - an engine bug must not fail the scan
            out[name] = Result(engine=name, title=getattr(mod, "TITLE", name), error=f"{type(e).__name__}: {e}")
    return out
