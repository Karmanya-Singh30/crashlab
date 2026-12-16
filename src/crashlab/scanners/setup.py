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


_LOCK = threading.Lock()


def _run_fetch(name: str) -> None:
    mod = _load(name)
    if mod is None:  # e.g. an installed wheel: scripts/ only exists in a checkout
        raise FileNotFoundError(f"scripts/{name}.py not found; run from a checkout or fetch the tools by hand")
    mod.main()


def ensure() -> None:
    if not _LOCK.acquire(blocking=False):  # a fetch is already running (one per process)
        return
    try:
        STATUS.pop("error", None)
        STATUS["state"] = "running"
        if not (BIN / "gitleaks.exe").exists() or not (BIN / "osv-scanner.exe").exists():
            _run_fetch("fetch_tools")
        if not DEFAULT_SEMGREP_RULES.exists():
            _run_fetch("fetch_rules")
        STATUS["state"] = "done"
    except BaseException as e:  # noqa: BLE001 - SystemExit (checksum mismatch), BadZipFile, URLError...: never leave "running"
        STATUS.update(state="failed", error=str(e) or type(e).__name__)
    finally:
        _LOCK.release()


def ensure_in_background() -> None:
    if _LOCK.locked() or STATUS.get("state") == "running":
        return
    threading.Thread(target=ensure, daemon=True, name="crashlab-setup").start()
