"""Download pinned gitleaks + osv-scanner (Windows x64) into tools/bin, verifying SHA-256.

Run: uv run python scripts/fetch_tools.py   (re-runs are idempotent)
Checksums come from the same GitHub release, so this guards against corruption, not a compromised release.
"""
import hashlib
import io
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


def sums(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            out[parts[1].lstrip("*")] = parts[0].lower()
    return out


def verify(name: str, data: bytes, table: dict[str, str]) -> None:
    got = hashlib.sha256(data).hexdigest()
    if table.get(name) != got:
        raise SystemExit(f"checksum mismatch for {name}: expected {table.get(name)}, got {got}")


def main() -> None:
    BIN.mkdir(parents=True, exist_ok=True)
    name = "gitleaks_8.30.1_windows_x64.zip"
    data = get(GL + name)
    verify(name, data, sums(get(GL + "gitleaks_8.30.1_checksums.txt").decode()))
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        (BIN / "gitleaks.exe").write_bytes(z.read("gitleaks.exe"))
    name = "osv-scanner_windows_amd64.exe"
    data = get(OSV + name)
    verify(name, data, sums(get(OSV + "osv-scanner_SHA256SUMS").decode()))
    (BIN / "osv-scanner.exe").write_bytes(data)
    print("ok", sorted(p.name for p in BIN.iterdir()))


if __name__ == "__main__":
    main()
