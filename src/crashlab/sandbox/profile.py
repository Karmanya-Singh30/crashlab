"""Resource profile of the test run: wall/cpu time and max RSS. MEASURED but SELF-REPORTED by code inside the container.

No psutil (nothing is installed in the container). A CrashLab-owned stdlib wrapper (assets/crashlab_profile.py, mounted
read-only at /crashlab) runs pytest and prints `<nonce> <json>` last. Limits: max_rss_kb is the largest descendant
(getrusage RUSAGE_CHILDREN, Linux KB), not a peak sum; the nonce is per-run random but lives in the container's env, so
hostile test code that reads /proc could still forge the line. Treat as indicative.
"""
from __future__ import annotations

import json
import math
import secrets
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel

from crashlab.engines import MEASURED
from crashlab.sandbox.faults import MOUNTS
from crashlab.sandbox.runner import SandboxResult, run_tests_with

Runner = Callable[..., SandboxResult]
KEYS = ("wall_s", "cpu_s", "max_rss_kb")


class Profile(BaseModel):
    label: str = MEASURED
    self_reported: bool = True
    note: str = "self-reported by the target's container; max_rss_kb is the largest child process, not a total"
    ok: bool = False
    wall_s: float | None = None
    cpu_s: float | None = None
    max_rss_kb: int | None = None


def parse_profile(out: str, nonce: str) -> dict | None:
    """Last line starting with the nonce wins; anything malformed or non-finite is rejected."""
    lines = [ln for ln in out.splitlines() if ln.startswith(nonce + " ")]
    if not lines:
        return None
    try:
        d = json.loads(lines[-1][len(nonce) + 1:])
        vals = [d[k] for k in KEYS]
    except (ValueError, KeyError, TypeError):
        return None
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0 for v in vals):
        return None
    return {k: d[k] for k in KEYS}


def profile_run(repo: Path, runner: Runner = run_tests_with) -> Profile:
    nonce = secrets.token_hex(16)
    r = runner(repo, cmd=["python", "/crashlab/crashlab_profile.py", "-q", "--no-header", "-p", "no:cacheprovider"],
               extra_ro_mounts=MOUNTS, env={"CRASHLAB_NONCE": nonce})
    d = parse_profile(r.stdout_tail, nonce)
    if d is None:
        return Profile(ok=False, note="no valid profile line (run failed, timed out, or the line was malformed)")
    return Profile(ok=r.ok, wall_s=d["wall_s"], cpu_s=d["cpu_s"], max_rss_kb=int(d["max_rss_kb"]))
