import io
import os
import stat
import zipfile
from pathlib import Path

import pytest

from crashlab.ingest import IngestError, Limits, import_zip


def make_zip(path: Path, entries: dict, compression=zipfile.ZIP_DEFLATED) -> Path:
    with zipfile.ZipFile(path, "w", compression) as zf:
        for name, data in entries.items():
            if isinstance(data, zipfile.ZipInfo):
                zf.writestr(data, "target")
            else:
                zf.writestr(name, data)
    return path


def run(tmp_path, entries, limits=None):
    z = make_zip(tmp_path / "a.zip", entries)
    return import_zip(z, tmp_path / "out", limits)


def test_happy_path_and_read_only(tmp_path):
    snap = run(tmp_path, {"src/a.py": "print(1)", "README.md": "hi"})
    assert snap.file_count == 2 and snap.bytes == 10 and not snap.skipped
    assert snap.source == "zip" and snap.commit_sha is None
    assert (snap.root / "src/a.py").read_text() == "print(1)"
    assert not ((snap.root / "src/a.py").stat().st_mode & stat.S_IWRITE)


@pytest.mark.parametrize("name,reason", [
    ("../evil.py", "traversal"),
    ("a/../../evil.py", "traversal"),
    ("/abs.py", "absolute_path"),
    ("C:/win.py", "drive_or_stream"),
    ("C:evil.py", "drive_or_stream"),
    ("a\\..\\b.py", "traversal" if os.name == "nt" else "backslash"),  # zipfile maps \\ to / on Windows
    ("file.py:stream", "drive_or_stream"),
    ("con.txt", "reserved_name"),
    ("dir/NUL", "reserved_name"),
    ("trail.", "trailing_dot_or_space"),
    ("x" * 300, "path_too_long"),
    ("n/nested.zip", "nested_archive"),
])
def test_unsafe_names_skipped(tmp_path, name, reason):
    snap = run(tmp_path, {name: "x", "ok.py": "1"})
    assert [(s.path, s.reason) for s in snap.skipped] == [(name.replace("\\", "/") if os.name == "nt" else name, reason)]
    assert snap.file_count == 1
    assert not (tmp_path / "evil.py").exists()
    assert sorted(p.name for p in snap.root.rglob("*") if p.is_file()) == ["ok.py"]


def test_symlink_skipped(tmp_path):
    zi = zipfile.ZipInfo("link")
    zi.external_attr = (stat.S_IFLNK | 0o777) << 16
    snap = run(tmp_path, {"link": zi, "ok.py": "1"})
    assert snap.skipped[0].reason == "symlink" and not (snap.root / "link").exists()


def test_duplicate_and_case_collision(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("A.py", "1")
        zf.writestr("a.py", "2")
        zf.writestr("A.py", "3")
    snap = import_zip(z, tmp_path / "out")
    assert [s.reason for s in snap.skipped] == ["duplicate_or_case_collision"] * 2
    assert (snap.root / "A.py").read_text() == "1"


def test_unwritable_names_skip_not_crash(tmp_path):
    # L1: file `a` then dir `A/`, and a Windows-invalid name, used to raise a bare OSError (HTTP 500)
    snap = run(tmp_path, {"a": "1", "A/b.py": "2", "x<y>.py": "3", "ok.py": "4"})
    assert (snap.root / "ok.py").exists()
    assert "unwritable_name" in {s.reason for s in snap.skipped} or os.name != "nt"


def test_encrypted_rejected(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"a.py": "x"})
    raw = bytearray(z.read_bytes())
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):  # set encryption flag bit
        i = raw.find(sig)
        off = i + (6 if sig == b"PK\x03\x04" else 8)
        raw[off] |= 1
    z.write_bytes(bytes(raw))
    with pytest.raises(IngestError) as e:
        import_zip(z, tmp_path / "out")
    assert e.value.code == "encrypted" and not (tmp_path / "out").exists()


def test_bad_archive(tmp_path):
    p = tmp_path / "a.zip"
    p.write_bytes(b"not a zip")
    with pytest.raises(IngestError) as e:
        import_zip(p, tmp_path / "out")
    assert e.value.code == "bad_archive"


def test_too_many_files(tmp_path):
    with pytest.raises(IngestError) as e:
        run(tmp_path, {f"f{i}": "x" for i in range(5)}, Limits(max_files=3))
    assert e.value.code == "too_many_files" and not (tmp_path / "out").exists()


def test_file_too_large(tmp_path):
    with pytest.raises(IngestError) as e:
        run(tmp_path, {"big": "x" * 2000}, Limits(max_file_bytes=1000))
    assert e.value.code == "file_too_large"


def test_total_too_large(tmp_path):
    with pytest.raises(IngestError) as e:
        run(tmp_path, {"a": "x" * 600, "b": "y" * 600}, Limits(max_total_bytes=1000))
    assert e.value.code == "total_too_large"


def test_compression_bomb_ratio(tmp_path):
    with pytest.raises(IngestError) as e:
        run(tmp_path, {"zeros": b"\0" * (5 * 1024 * 1024)})
    assert e.value.code == "compression_ratio"


def test_lying_header_sizes_not_trusted(tmp_path):
    # patch the declared file_size down to 1; streaming counters must still catch it
    z = make_zip(tmp_path / "a.zip", {"big": "x" * 5000})
    raw = bytearray(z.read_bytes())
    for sig, off in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
        i = raw.find(sig) + off
        raw[i:i + 4] = (1).to_bytes(4, "little")
    z.write_bytes(bytes(raw))
    with pytest.raises((IngestError, zipfile.BadZipFile)) as e:
        import_zip(z, tmp_path / "out", Limits(max_file_bytes=1000))
    assert getattr(e.value, "code", "bad_archive") in ("file_too_large", "bad_archive")


def test_dest_not_empty(tmp_path):
    (tmp_path / "out").mkdir()
    (tmp_path / "out/x").write_text("1")
    with pytest.raises(IngestError) as e:
        run(tmp_path, {"a": "1"})
    assert e.value.code == "dest_not_empty"
    assert (tmp_path / "out/x").exists()  # pre-existing content untouched


def test_nested_archive_not_extracted(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("inner.py", "1")
    snap = run(tmp_path, {"in.zip": inner.getvalue()})
    assert snap.skipped[0].reason == "nested_archive" and snap.file_count == 0
