"""CrashLab pytest plugin, mounted read-only at /crashlab and loaded with `-p crashlab_faults`.

Selected by env CRASHLAB_FAULT. Patches in-process only; stdlib only. Never imported by CrashLab itself.
"""
import builtins
import errno
import io
import json
import os
import socket
import time

MODE = os.environ.get("CRASHLAB_FAULT", "")
_KEEP_ENV = {"PATH", "HOME", "LANG", "TMPDIR", "PWD", "HOSTNAME"}


def _boom(*_a, **_k):
    raise OSError(f"crashlab fault: {MODE}")


def _network_down():
    socket.socket.connect = _boom
    socket.socket.connect_ex = _boom
    socket.getaddrinfo = _boom


def _disk_full():
    real = builtins.open

    def fake(file, mode="r", *a, **k):
        writing = isinstance(file, (str, bytes, os.PathLike)) and any(c in mode for c in "wax+")
        if writing and not os.path.abspath(os.fsdecode(file)).startswith("/tmp/"):
            raise OSError(errno.ENOSPC, "crashlab fault: disk_full")
        return real(file, mode, *a, **k)

    builtins.open = io.open = fake


def _slow_io():
    real = builtins.open

    def fake(*a, **k):
        time.sleep(0.05)
        return real(*a, **k)

    builtins.open = io.open = fake


def _clock_skew():
    real = time.time
    time.time = lambda: real() + 86400


def _env_missing():
    for k in list(os.environ):
        if k not in _KEEP_ENV and not k.startswith(("CRASHLAB_", "PYTHON", "LC_")):
            del os.environ[k]


def _exception_in_dependency():
    # stand-in for "a dependency raised": common stdlib entry points used to talk to the outside
    import urllib.request

    def raiser(*_a, **_k):
        raise RuntimeError("crashlab fault: exception_in_dependency")

    json.loads = json.load = urllib.request.urlopen = raiser


_FAULTS = {"network_down": _network_down, "disk_full": _disk_full, "slow_io": _slow_io, "clock_skew": _clock_skew,
           "env_missing": _env_missing, "exception_in_dependency": _exception_in_dependency}


def pytest_sessionstart(session):
    if MODE in _FAULTS:
        _FAULTS[MODE]()
