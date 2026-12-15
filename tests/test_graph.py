import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from crashlab.api.app import create_app
from crashlab.core.store import connect, load_graph, save_run
from crashlab.graph import build_graph
from crashlab.scanners.runner import ScanResult


def _tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _edges(g) -> set[tuple[str, str, bool, tuple[str, ...]]]:
    return {(e.source, e.target, e.external, tuple(e.names)) for e in g.edges}


def _no_findings(_repo):
    return ScanResult(findings=[], errors={})


def test_src_layout_names_and_packages(tmp_path):
    root = _tree(tmp_path, {
        "src/pkg/__init__.py": "",
        "src/pkg/api/__init__.py": "",
        "src/pkg/api/app.py": "",
        "scripts/tool.py": "",
    })
    g = build_graph(root)
    names = {n.path: (n.module, n.package) for n in g.nodes}
    assert names["src/pkg/__init__.py"] == ("pkg", True)
    assert names["src/pkg/api/app.py"] == ("pkg.api.app", False)
    assert names["scripts/tool.py"] == ("tool", False)  # scripts/ is not a package: name is the stem
    assert all("\\" not in n.path and not n.path.startswith("/") for n in g.nodes)


def test_namespace_dir_import_resolves_internally(tmp_path):
    root = _tree(tmp_path, {"ns/a.py": "", "m.py": "import ns.a\n"})
    g = build_graph(root)
    assert "ns" not in g.external  # was a false "third-party dependency" -> delete ns/a.py showed nothing affected
    assert any(e.source == "m.py" and e.target == "ns/a.py" for e in g.edges)


def test_absolute_from_and_star_imports(tmp_path):
    root = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/a.py": "from pkg.b import helper\nimport pkg.c.d\n",
        "pkg/b.py": "def helper(): pass\n",
        "pkg/c/__init__.py": "",
        "pkg/c/d.py": "from pkg import b\nfrom pkg.b import *\n",
    })
    e = _edges(build_graph(root))
    assert ("pkg/a.py", "pkg/b.py", False, ("helper",)) in e
    assert ("pkg/a.py", "pkg/c/d.py", False, ("*",)) in e  # import pkg.c.d -> longest internal prefix
    assert ("pkg/c/d.py", "pkg/__init__.py", False, ("b",)) in e  # from pkg import b: package edge with the name
    assert ("pkg/c/d.py", "pkg/b.py", False, ("*",)) in e  # and the submodule is the real dependency


def test_relative_imports_and_overflow(tmp_path):
    root = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/x.py": "",
        "pkg/sub/__init__.py": "",
        "pkg/sub/y.py": "from . import z\nfrom .. import x\nfrom ..x import thing\n",
        "pkg/sub/z.py": "from ....far import q\n",  # four dots climbs past the top of the tree
    })
    g = build_graph(root)
    e = _edges(g)
    assert ("pkg/sub/y.py", "pkg/sub/z.py", False, ("*",)) in e  # from . import z
    assert ("pkg/sub/y.py", "pkg/x.py", False, ("*", "thing")) in e  # from .. import x + from ..x import thing, merged
    assert g.unresolved == ["pkg/sub/z.py"]  # recorded, not raised


def test_stdlib_and_third_party_are_external(tmp_path):
    root = _tree(tmp_path, {"app.py": "import json\nfrom flask import Flask\nimport requests.adapters\n"})
    g = build_graph(root)
    assert g.stdlib == ["json"]
    assert g.external == ["flask", "requests"]
    assert ("app.py", "flask", True, ("Flask",)) in _edges(g)
    assert ("app.py", "requests", True, ("*",)) in _edges(g)


def test_entry_points_and_syntax_error_does_not_break_graph(tmp_path):
    root = _tree(tmp_path, {
        "web.py": "from flask import Flask\napp = Flask(__name__)\n",
        "api.py": "from fastapi import FastAPI\napi = FastAPI()\n",
        "cli.py": "if __name__ == '__main__':\n    pass\n",
        "broken.py": "def (:\n",
    })
    g = build_graph(root)
    kinds = {(e.kind, e.path) for e in g.entry_points}
    assert ("flask-app", "web.py") in kinds
    assert ("fastapi-app", "api.py") in kinds
    assert ("main-guard", "cli.py") in kinds
    assert g.skipped == ["broken.py"]
    assert {"web.py", "api.py", "cli.py", "broken.py"} <= {n.path for n in g.nodes}


def test_ambiguous_module_names_are_recorded(tmp_path):
    g = build_graph(_tree(tmp_path, {"a/main.py": "", "b/main.py": ""}))
    assert g.ambiguous == ["main"]


def test_store_round_trip_and_missing_graph(tmp_path):
    g = build_graph(_tree(tmp_path, {"m.py": "import os\n"}))
    db = connect()
    with_graph = save_run(db, "r", [], {}, g)
    without = save_run(db, "r", [], {})
    assert load_graph(db, with_graph) == g
    try:
        load_graph(db, without)
    except KeyError:
        pass
    else:
        raise AssertionError("run saved without a graph must not return one")


def test_api_graph_endpoint(tmp_path):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("pkg/__init__.py", "")
        z.writestr("pkg/a.py", "import os\nfrom pkg import b\n")
        z.writestr("pkg/b.py", "")
    c = TestClient(create_app(tmp_path / "data", scan=_no_findings), base_url="http://127.0.0.1")
    imp = c.post("/imports", files={"file": ("r.zip", b.getvalue(), "application/zip")}).json()
    rid = c.post("/runs", json={"import_id": imp["import_id"]}).json()["run_id"]

    r = c.get(f"/runs/{rid}/graph")
    assert r.status_code == 200
    body = r.json()
    assert {n["path"] for n in body["nodes"]} == {"pkg/__init__.py", "pkg/a.py", "pkg/b.py"}
    assert {"source": "pkg/a.py", "target": "pkg/b.py", "external": False, "names": ["*"]} in body["edges"]
    assert {"source": "pkg/a.py", "target": "os", "external": True, "names": ["*"]} in body["edges"]
    assert str(tmp_path) not in r.text

    assert c.get("/runs/" + "0" * 32 + "/graph").status_code == 404
    assert c.get("/runs/..%2f..%2fx/graph").status_code == 404
    db = connect(str(tmp_path / "data" / "runs.sqlite"))
    old = save_run(db, "legacy", [], {})  # a run saved before graphs were stored
    db.close()
    assert c.get(f"/runs/{old}/graph").status_code == 404
