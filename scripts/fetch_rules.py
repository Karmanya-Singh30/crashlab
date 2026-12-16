"""Download the Semgrep python rules at a pinned commit into rules/semgrep/ (run once, re-runs are idempotent).

Run: uv run python scripts/fetch_rules.py

The rules are NOT part of this repo: the Semgrep Rules License v1.0 allows internal business use only and
forbids redistribution. Running this script downloads them from Semgrep's own repository to your machine,
which is your use under that licence (https://semgrep.dev/legal/rules-license). Read it before you run this.
"""
import hashlib
import io
import shutil
import urllib.request
import zipfile
from pathlib import Path

SHA = "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"
URL = f"https://github.com/semgrep/semgrep-rules/archive/{SHA}.zip"
ARCHIVE_SHA256 = "4a4b3bb57c77a14303a6554559890fc51b80728c7cd59b4debbeba5fcd49d8d3"  # of the zip for SHA above
DEST = Path(__file__).resolve().parent.parent / "rules" / "semgrep"


def main() -> None:
    with urllib.request.urlopen(URL, timeout=180) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != ARCHIVE_SHA256:  # shortcut: GitHub archive bytes can change if it re-compresses; re-pin after review
        raise SystemExit(f"checksum mismatch for rules archive: expected {ARCHIVE_SHA256}, got {got}")
    root = f"semgrep-rules-{SHA}/"
    if DEST.exists():
        shutil.rmtree(DEST)
    DEST.mkdir(parents=True)
    n = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            rel = name[len(root):]
            if not (rel.startswith("python/") or rel == "LICENSE") or name.endswith("/"):
                continue
            target = (DEST / rel).resolve()
            if DEST.resolve() not in target.parents:  # zip-slip guard
                raise SystemExit(f"unsafe path in archive: {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(name))
            n += 1
    (DEST / "SOURCE.txt").write_text(f"https://github.com/semgrep/semgrep-rules commit {SHA}, python/ only\n")
    print(f"ok: {n} files in {DEST}")


if __name__ == "__main__":
    main()
