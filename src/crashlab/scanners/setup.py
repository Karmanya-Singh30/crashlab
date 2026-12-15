"""First-run download of the pinned scanner binaries and Semgrep rules (reuses scripts/fetch_*.py).

Runs in a background thread at API start. Failures are recorded in STATUS, never raised: a scan
then reports the scanner as not run, as before. Set CRASHLAB_AUTOFETCH=0 to disable.
shortcut: binaries are Windows x64 only (fetch_tools.py), add other platforms when needed.
"""
from __future__ import annotations

import importlib.util
import threading
from pathlib import Path

from crashlab.scanners.runner import BIN, DEFAULT_SEMGREP_RULES

SCRIPTS = Path(__file__).resolve().parents[3] / "scripts"
STATUS: dict[str, str] = {"state": "idle"}


def _load(name: str):
    path = SCRIPTS / f"{name}.py"
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ensure() -> None:
    STATUS["state"] = "running"
    try:
        if not (BIN / "gitleaks.exe").exists() or not (BIN / "osv-scanner.exe").exists():
            mod = _load("fetch_tools")
            if mod:
                mod.main()
        if not DEFAULT_SEMGREP_RULES.exists():
            mod = _load("fetch_rules")
            if mod:
                mod.main()
        STATUS["state"] = "done"
    except (OSError, ValueError, SystemExit) as e:  # SystemExit: checksum mismatch in fetch_tools
        STATUS.update(state="failed", error=str(e) or type(e).__name__)


def ensure_in_background() -> None:
    threading.Thread(target=ensure, daemon=True, name="crashlab-setup").start()
