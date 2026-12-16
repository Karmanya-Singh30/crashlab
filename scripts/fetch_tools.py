"""Download pinned gitleaks + osv-scanner (Windows x64) into tools/bin, verifying SHA-256.

Run: uv run python scripts/fetch_tools.py   (re-runs are idempotent)
The SHA-256 of each asset is pinned below (committed to this repo), so a swapped release asset or a redirect to
another host fails the check. To bump a version, download the new asset, review it, and update URL and hash together.
"""
import hashlib
import io
import os
import urllib.request
import zipfile
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "tools" / "bin"
GL = "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/"
OSV = "https://github.com/google/osv-scanner/releases/download/v2.7.1/"


def get(url: str) -> bytes:
    if not url.startswith("https://github.com/"):
        raise ValueError(url)
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


PINNED = {
    "gitleaks_8.30.1_windows_x64.zip": "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
    "osv-scanner_windows_amd64.exe": "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800",
}


def verify(name: str, data: bytes) -> None:
    got = hashlib.sha256(data).hexdigest()
    if PINNED.get(name) != got:
        raise SystemExit(f"checksum mismatch for {name}: expected {PINNED.get(name)}, got {got}")


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".part")  # a scan never sees a half-written binary
    tmp.write_bytes(data)
    os.replace(tmp, path)


def main() -> None:
    BIN.mkdir(parents=True, exist_ok=True)
    name = "gitleaks_8.30.1_windows_x64.zip"
    data = get(GL + name)
    verify(name, data)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        write_atomic(BIN / "gitleaks.exe", z.read("gitleaks.exe"))
    name = "osv-scanner_windows_amd64.exe"
    data = get(OSV + name)
    verify(name, data)
    write_atomic(BIN / "osv-scanner.exe", data)
    print("ok", sorted(p.name for p in BIN.iterdir()))


if __name__ == "__main__":
    main()
