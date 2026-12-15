import os
from pathlib import Path

import pytest

from crashlab.ingest import IngestError, Limits, core, import_github, import_local


def test_local_copy_skips_git_and_links(tmp_path):
    src = tmp_path / "src"
    (src / ".git").mkdir(parents=True)
    (src / ".git/config").write_text("x")
    (src / "pkg").mkdir()
    (src / "pkg/a.py").write_text("1")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("s")
    try:
        os.symlink(outside, src / "dirlink", target_is_directory=True)
        os.symlink(outside / "secret.txt", src / "filelink")
        links = True
    except OSError:
        links = False  # Windows without symlink privilege
    snap = import_local(src, tmp_path / "out")
    assert snap.file_count == 1 and (snap.root / "pkg/a.py").exists()
    assert not (snap.root / ".git").exists() and not (snap.root / "dirlink").exists()
    if links:
        assert {s.path for s in snap.skipped} == {"dirlink", "filelink"}
    assert (src / "pkg/a.py").read_text() == "1"  # original untouched
    assert (outside / "secret.txt").exists()


def test_local_caps(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    for i in range(4):
        (src / f"f{i}").write_text("x" * 10)
    with pytest.raises(IngestError) as e:
        import_local(src, tmp_path / "out", Limits(max_files=3))
    assert e.value.code == "too_many_files" and not (tmp_path / "out").exists()
    with pytest.raises(IngestError) as e:
        import_local(src, tmp_path / "out2", Limits(max_file_bytes=5))
    assert e.value.code == "file_too_large"


def test_local_dest_inside_source(tmp_path):
    with pytest.raises(IngestError) as e:
        import_local(tmp_path, tmp_path / "out")
    assert e.value.code == "dest_inside_source"


@pytest.mark.parametrize("url", [
    "http://github.com/o/r",
    "https://gitlab.com/o/r",
    "https://github.com.evil.com/o/r",
    "https://evil.com/github.com/o/r",
    "https://user@github.com/o/r",
    "https://github.com/o/r/extra",
    "https://github.com/o/r; rm -rf /",
    "https://github.com/o/r --upload-pack=x",
    "file:///etc/passwd",
    "ssh://git@github.com/o/r",
    "https://github.com/../r",
    "https://github.com/o",
    "-c https://github.com/o/r",
])
def test_github_rejects_bad_urls(tmp_path, url):
    with pytest.raises(IngestError) as e:
        import_github(url, tmp_path / "out")
    assert e.value.code == "bad_url" and not (tmp_path / "out").exists()


def test_github_mocked_clone(tmp_path, monkeypatch):
    calls = []

    def fake_git(args, timeout):
        calls.append(args)
        if "clone" in args:
            repo = Path(args[-1])
            (repo / ".git/hooks").mkdir(parents=True)
            (repo / ".git/hooks/post-checkout").write_text("evil")
            (repo / "main.py").write_text("print(1)")
            return ""
        return "abc123"

    monkeypatch.setattr(core, "_git", fake_git)
    snap = import_github("https://github.com/o/r.git", tmp_path / "out")
    clone = calls[0]
    assert snap.commit_sha == "abc123" and snap.source == "github" and snap.file_count == 1
    assert not (snap.root / ".git").exists()
    assert f"core.hooksPath={os.devnull}" in clone and "protocol.file.allow=never" in clone
    assert "--depth" in clone and "--no-recurse-submodules" in clone
    assert clone[clone.index("--") + 1] == "https://github.com/o/r.git"


def test_github_clone_failure_cleans_up(tmp_path, monkeypatch):
    def boom(args, timeout):
        raise IngestError("clone_timeout")

    monkeypatch.setattr(core, "_git", boom)
    with pytest.raises(IngestError) as e:
        import_github("https://github.com/o/r", tmp_path / "out")
    assert e.value.code == "clone_timeout" and not (tmp_path / "out").exists()


@pytest.mark.network
def test_github_real_clone(tmp_path):
    snap = import_github("https://github.com/octocat/Hello-World", tmp_path / "out")
    assert snap.commit_sha and snap.file_count >= 1
