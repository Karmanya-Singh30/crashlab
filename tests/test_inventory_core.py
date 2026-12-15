from pathlib import Path

from crashlab.ingest import Snapshot
from crashlab.inventory import build_inventory


def inv(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return build_inventory(Snapshot(root=tmp_path, source="local"))


def kinds(i):
    return {(e.kind, e.path) for e in i.entry_points}


def test_flask(tmp_path):
    i = inv(tmp_path, {"app.py": "from flask import Flask\napp = Flask(__name__)\nif __name__ == '__main__':\n    app.run()\n"})
    assert "flask" in i.frameworks
    assert ("flask-app", "app.py") in kinds(i) and ("main-guard", "app.py") in kinds(i)


def test_fastapi(tmp_path):
    i = inv(tmp_path, {"m.py": "import fastapi\napp = fastapi.FastAPI()\n"})
    assert i.frameworks == ["fastapi"] and ("fastapi-app", "m.py") in kinds(i)


def test_django(tmp_path):
    i = inv(tmp_path, {"manage.py": "import django\n", "proj/wsgi.py": "x = 1\n", "proj/asgi.py": ""})
    assert i.frameworks == ["django"]
    assert {("django-manage", "manage.py"), ("wsgi", "proj/wsgi.py"), ("asgi", "proj/asgi.py")} <= kinds(i)


def test_locked_requirements(tmp_path):
    i = inv(tmp_path, {"requirements.txt": "Flask==3.0.0\nrequests==2.31.0  # c\n"})
    assert i.dependency_status == "locked"
    assert [(p.name, p.version) for p in i.pinned] == [("flask", "3.0.0"), ("requests", "2.31.0")]


def test_locked_uv_lock(tmp_path):
    i = inv(tmp_path, {"pyproject.toml": '[project]\nname="x"\ndependencies=["a>=1"]\n',
                       "uv.lock": '[[package]]\nname = "a"\nversion = "1.2"\n'})
    assert i.dependency_status == "locked" and i.pinned[0].version == "1.2"


def test_unresolved(tmp_path):
    i = inv(tmp_path, {"requirements.txt": "flask>=2\nrequests==2.0\n"})
    assert i.dependency_status == "unresolved" and i.dependency_label == "unresolved, not scanned"
    i = inv(tmp_path / "b", {"pyproject.toml": '[project]\nname="x"\ndependencies=["a>=1"]\n'})
    assert i.dependency_status == "unresolved"


def test_none(tmp_path):
    i = inv(tmp_path, {"a.py": "x=1\n"})
    assert i.dependency_status == "none" and i.frameworks == ["unknown"]


def test_broken_syntax_not_fatal(tmp_path):
    i = inv(tmp_path, {"bad.py": "def (:\n", "ok.py": "import torch\n"})
    assert i.syntax_errors == ["bad.py"] and "ml" in i.frameworks


def test_vendored_skipped_and_non_python(tmp_path):
    i = inv(tmp_path, {"node_modules/x/a.js": "1", ".venv/lib/b.py": "x", "a.py": "x=1\n", "w.js": "x\n"})
    assert {"node_modules/", ".venv/"} <= set(i.skipped)
    assert i.python_files == ["a.py"] and i.not_analysed == ["javascript"]


def test_env_not_stored_and_infra(tmp_path):
    i = inv(tmp_path, {".env": "SECRET=hunter2\n", "Dockerfile": "FROM x\n", ".github/workflows/t.yml": "on: push\n"})
    assert i.env_files == [".env"] and "hunter2" not in i.model_dump_json()
    assert i.docker == ["Dockerfile"] and i.ci == [".github/workflows/t.yml"]


def test_console_scripts_and_deterministic(tmp_path):
    files = {"pyproject.toml": '[project]\nname="x"\n[project.scripts]\nfoo="x:main"\n'}
    i = inv(tmp_path, files)
    assert ("console_script", "pyproject.toml") in kinds(i) and {"cli", "library"} <= set(i.frameworks)
    assert i.model_dump_json() == build_inventory(Snapshot(root=tmp_path, source="local")).model_dump_json()
