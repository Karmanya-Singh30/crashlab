"""Exit 0 only if every external scanner runs and reports its version."""
import shutil
import subprocess
import sys
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "tools" / "bin"
TOOLS = {"semgrep": ["--version"], "bandit": ["--version"], "gitleaks": ["version"], "osv-scanner": ["--version"]}


def find(name: str) -> str | None:
    local = BIN / f"{name}.exe"
    return str(local) if local.exists() else shutil.which(name)


def main() -> int:
    bad = 0
    for name, args in TOOLS.items():
        exe = find(name)
        if not exe:
            print(f"MISSING {name}")
            bad += 1
            continue
        r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=60, check=False)
        out = (r.stdout or r.stderr).strip().splitlines()
        print(f"{'ok' if r.returncode == 0 else 'FAIL'} {name}: {out[0] if out else ''}")
        bad += r.returncode != 0
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
