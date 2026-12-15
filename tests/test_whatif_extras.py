import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from crashlab.api.app import create_app
from crashlab.findings import Evidence, Finding
from crashlab.graph import build_graph
from crashlab.graph.whatif import (
    LABEL,
    AlterSchema,
    ApplyRecommendation,
    LoseExternalApi,
    RemoveFunction,
    UpgradeDependency,
    what_if,
)
from crashlab.scanners.runner import ScanResult

FILES = {
    "pkg/__init__.py": "",
    "pkg/base.py": "from pydantic import BaseModel\ndef helper(x):\n    return x\n\nclass M(BaseModel):\n    a: int\n",
    "pkg/mid.py": "from pkg.base import helper\n",
    "pkg/top.py": "from pkg import mid\n",
    "pkg/star.py": "from pkg.base import *\n",
    "pkg/other.py": "from pkg.base import M\n",
    "pkg/deps.py": "import yaml\nimport os\n",
    "pkg/up.py": "import pkg.deps\n",
}


def _f(i, file, category="c", fix="do x"):
    ev = Evidence(source="semgrep", rule_id="r", severity="high", confidence="high")
    return Finding(id=f"f{i}", severity="high", confidence="high", file=file, line=1, category=category,
                   remediation=fix, evidence=[ev])


FINDINGS = [_f(0, "pkg/base.py"), _f(1, "pkg/base.py"), _f(2, "pkg/base.py", "other"), _f(3, "pkg/mid.py"),
            _f(4, "pkg/deps.py")]


@pytest.fixture
def graph(tmp_path):
    for rel, text in FILES.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return build_graph(tmp_path)


def test_remove_function(graph):
    r = what_if(graph, FINDINGS, RemoveFunction(kind="remove_function", path="pkg/base.py", name="helper"))
    assert r.label == LABEL
    assert r.direct == ["pkg/mid.py", "pkg/star.py"]  # other.py imports only M
    assert r.transitive == ["pkg/top.py"]
    assert any("calls are not tracked" in s for s in r.limits)
    with pytest.raises(ValueError):
        what_if(graph, [], RemoveFunction(kind="remove_function", path="pkg/base.py", name="nope"))
    with pytest.raises(LookupError):
        what_if(graph, [], RemoveFunction(kind="remove_function", path="zz.py", name="x"))


def test_upgrade_and_lose_external_api(graph):
    r = what_if(graph, FINDINGS, UpgradeDependency(kind="upgrade_dependency", name="yaml", to_version="7"))
    assert r.direct == ["pkg/deps.py"] and r.transitive == ["pkg/up.py"]
    assert any("behave differently" in s for s in r.limits)
    assert [f.severity for f in r.findings] == ["high"] and r.findings[0].status == "affected"
    r = what_if(graph, FINDINGS, LoseExternalApi(kind="lose_external_api", name="yaml"))
    assert r.direct == ["pkg/deps.py"]
    with pytest.raises(LookupError):
        what_if(graph, [], LoseExternalApi(kind="lose_external_api", name="requests"))
    with pytest.raises(ValueError):
        what_if(graph, [], UpgradeDependency(kind="upgrade_dependency", name="os"))


def test_alter_schema_notes_model_base(graph):
    r = what_if(graph, [], AlterSchema(kind="alter_schema", path="pkg/base.py", name="M"))
    assert "pkg/other.py" in r.direct and "pkg/star.py" in r.possible
    assert any("model base" in s and "BaseModel" in s for s in r.limits)
    with pytest.raises(ValueError):
        what_if(graph, [], AlterSchema(kind="alter_schema", path="pkg/base.py", name="helper2"))


def test_apply_recommendation(graph):
    r = what_if(graph, FINDINGS, ApplyRecommendation(kind="apply_recommendation", finding_index=0))
    st = {f.index: f.status for f in r.findings}
    assert st == {0: "removed", 1: "removed", 2: "affected", 3: "touched"}
    assert "pkg/mid.py" in r.direct and any("do x" in s for s in r.limits)
    with pytest.raises(LookupError):
        what_if(graph, FINDINGS, ApplyRecommendation(kind="apply_recommendation", finding_index=99))
    with pytest.raises(ValueError):
        ApplyRecommendation(kind="apply_recommendation", finding_index=-1)


def test_api_route_accepts_new_kind(tmp_path):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.py", "def f():\n    pass\n")
        z.writestr("b.py", "from a import f\n")
    c = TestClient(create_app(tmp_path / "data", scan=lambda _r: ScanResult(findings=[], errors={})),
                   base_url="http://127.0.0.1")
    imp = c.post("/imports", files={"file": ("r.zip", b.getvalue(), "application/zip")}).json()
    rid = c.post("/runs", json={"import_id": imp["import_id"]}).json()["run_id"]
    r = c.post(f"/runs/{rid}/what-if", json={"kind": "remove_function", "path": "a.py", "name": "f"})
    assert r.status_code == 200 and r.json()["direct"] == ["b.py"]
    assert c.post(f"/runs/{rid}/what-if", json={"kind": "apply_recommendation", "finding_index": 5}).status_code == 404
