import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from crashlab.api.app import create_app
from crashlab.core.store import connect, save_run
from crashlab.findings import Evidence, Finding
from crashlab.graph import build_graph
from crashlab.graph.whatif import (
    LABEL,
    ChangeSignature,
    DeleteFile,
    RemoveDependency,
    WhatIfResult,
    what_if,
)
from crashlab.scanners.runner import ScanResult

FILES = {
    "pkg/__init__.py": "",
    "pkg/base.py": "def helper(x):\n    return x\n\nclass Thing:\n    pass\n",
    "pkg/mid.py": "from pkg.base import helper\n",
    "pkg/top.py": "from pkg import mid\n",
    "pkg/cfg.py": "import pkg.base\n",
    "pkg/cycle_a.py": "import pkg.cycle_b\n",
    "pkg/cycle_b.py": "import pkg.cycle_a\n",
    "pkg/deps.py": "import yaml\n",
    "pkg/dep2.py": "from yaml import safe_load\nimport os\n",
}


def _finding(i: int, file: str) -> Finding:
    ev = Evidence(source="semgrep", rule_id="r", severity="high", confidence="high")
    return Finding(id=f"f{i}", severity="high", confidence="high", file=file, line=1, evidence=[ev])


@pytest.fixture
def graph(tmp_path: Path):
    for rel, text in FILES.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return build_graph(tmp_path)


FINDINGS = [_finding(0, "pkg/base.py"), _finding(1, "pkg/mid.py"), _finding(2, "pkg/top.py"), _finding(3, "pkg/deps.py")]


def test_delete_file_separates_direct_from_transitive(graph):
    r = what_if(graph, FINDINGS, DeleteFile(kind="delete_file", path="pkg/base.py"))
    assert r.label == LABEL
    assert r.changed == ["pkg/base.py"]
    assert r.direct == ["pkg/cfg.py", "pkg/mid.py"]
    assert r.transitive == ["pkg/top.py"]
    by_file = {f.file: f.status for f in r.findings}
    assert by_file == {"pkg/base.py": "removed", "pkg/mid.py": "affected", "pkg/top.py": "affected"}


def test_cycle_terminates_and_does_not_report_the_changed_file(graph):
    r = what_if(graph, FINDINGS, DeleteFile(kind="delete_file", path="pkg/cycle_a.py"))
    assert r.direct == ["pkg/cycle_b.py"]
    assert r.transitive == []


def test_remove_dependency_refuses_stdlib_and_unknown_names(graph):
    r = what_if(graph, FINDINGS, RemoveDependency(kind="remove_dependency", name="yaml"))
    assert r.direct == ["pkg/dep2.py", "pkg/deps.py"]
    assert r.changed == [] and r.possible == [] and r.transitive == []
    assert any("distribution name" in s for s in r.limits)
    with pytest.raises(ValueError):
        what_if(graph, FINDINGS, RemoveDependency(kind="remove_dependency", name="os"))
    with pytest.raises(LookupError):
        what_if(graph, FINDINGS, RemoveDependency(kind="remove_dependency", name="requests"))


def test_change_signature_direct_versus_possible(graph):
    r = what_if(graph, FINDINGS, ChangeSignature(kind="change_signature", path="pkg/base.py", function="helper"))
    assert r.direct == ["pkg/mid.py"]  # imports helper by name
    assert r.possible == ["pkg/cfg.py"]  # whole-module import; may call helper
    assert r.transitive == []
    assert r.target == "pkg/base.py:helper"


def test_change_signature_checks_the_function_exists(graph):
    with pytest.raises(ValueError):
        what_if(graph, FINDINGS, ChangeSignature(kind="change_signature", path="pkg/base.py", function="nope"))
    r = what_if(graph, FINDINGS, ChangeSignature(kind="change_signature", path="pkg/base.py", function="Thing"))
    assert r.direct == [] and r.possible == ["pkg/cfg.py"]


def test_unknown_path_is_not_found_and_bad_paths_are_rejected(graph):
    with pytest.raises(LookupError):
        what_if(graph, FINDINGS, DeleteFile(kind="delete_file", path="pkg/missing.py"))
    for bad in ["../x.py", "/abs.py", "C:/x.py", ""]:
        with pytest.raises(ValueError):
            DeleteFile(kind="delete_file", path=bad)
    with pytest.raises(ValueError):
        ChangeSignature(kind="change_signature", path="pkg/base.py", function="a-b")


def test_defines_recorded_per_node(graph):
    nodes = {n.path: n for n in graph.nodes}
    assert nodes["pkg/base.py"].defines == ["Thing", "helper"]
    assert nodes["pkg/mid.py"].defines == []


def test_api_what_if_endpoint(tmp_path):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("pkg/__init__.py", "")
        z.writestr("pkg/a.py", "def f():\n    pass\n")
        z.writestr("pkg/b.py", "import pkg.a\n")
    c = TestClient(create_app(tmp_path / "data", scan=lambda _r: ScanResult(findings=FINDINGS, errors={})),
                   base_url="http://127.0.0.1")
    imp = c.post("/imports", files={"file": ("r.zip", b.getvalue(), "application/zip")}).json()
    rid = c.post("/runs", json={"import_id": imp["import_id"]}).json()["run_id"]

    r = c.post(f"/runs/{rid}/what-if", json={"kind": "delete_file", "path": "pkg/a.py"})
    assert r.status_code == 200
    body = r.json()
    assert body["label"] == LABEL
    assert body["direct"] == ["pkg/b.py"]
    assert str(tmp_path) not in r.text

    assert c.post(f"/runs/{rid}/what-if", json={"kind": "delete_file", "path": "../x.py"}).status_code == 422
    assert c.post(f"/runs/{rid}/what-if", json={"kind": "delete_file", "path": "pkg/zz.py"}).status_code == 404
    assert c.post(f"/runs/{rid}/what-if", json={"kind": "nope"}).status_code == 422
    assert c.post("/runs/" + "0" * 32 + "/what-if", json={"kind": "delete_file", "path": "pkg/a.py"}).status_code == 404

    db = connect(str(tmp_path / "data" / "runs.sqlite"))
    old = save_run(db, "legacy", [], {})  # a run saved before graphs were stored
    db.close()
    assert c.post(f"/runs/{old}/what-if", json={"kind": "delete_file", "path": "pkg/a.py"}).status_code == 404


def test_signature_change_follows_init_reexport(tmp_path):
    for rel, src in {"pkg/__init__.py": "from pkg.a import f\n", "pkg/a.py": "def f(): pass\n",
                     "use.py": "from pkg import f\n", "star.py": "import pkg\n"}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(src)
    r = what_if(build_graph(tmp_path), [], ChangeSignature(kind="change_signature", path="pkg/a.py", function="f"))
    assert r.direct == ["pkg/__init__.py", "use.py"]
    assert r.possible == ["star.py"]
    assert any("subclasses" in s for s in r.limits)


def test_unknown_dependency_error_names_the_import_names_seen(graph):
    with pytest.raises(LookupError, match=r"import name.*yaml"):
        what_if(graph, FINDINGS, RemoveDependency(kind="remove_dependency", name="PyYAML"))


def _write(root, files):
    for name, body in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body)


def test_signature_change_reaches_subclass_and_its_importers(tmp_path):
    _write(tmp_path, {"a.py": "class K:\n    pass\n", "b.py": "from a import K\nclass L(K):\n    pass\n",
                      "c.py": "from b import L\nL()\n"})
    r = what_if(build_graph(tmp_path), [], ChangeSignature(kind="change_signature", path="a.py", function="K"))
    assert "b.py" in r.direct and "c.py" in r.direct


def test_script_named_in_dockerfile_is_reported(tmp_path):
    _write(tmp_path, {"run.py": "print(1)\n", "Dockerfile": "CMD python run.py\n", ".github/ci.yml": "run: python run.py\n"})
    r = what_if(build_graph(tmp_path), [], DeleteFile(kind="delete_file", path="run.py"))
    assert r.referenced_by == [".github/ci.yml", "Dockerfile"]


def test_result_label_is_pinned():
    with pytest.raises(ValueError):
        WhatIfResult(kind="x", target="y", label="safe")
