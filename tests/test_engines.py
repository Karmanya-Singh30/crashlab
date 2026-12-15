import sys
import types

from fastapi.testclient import TestClient
from test_api import _fake_scan, _up, _zip

from crashlab.api.app import create_app
from crashlab.engines import Ctx, Item, Result, run_all
from crashlab.graph import Graph


def _ctx(tmp_path):
    return Ctx(tmp_path, Graph(), [])


def test_run_all_skips_missing_and_isolates_failures(tmp_path, monkeypatch):
    ok = types.ModuleType("crashlab.engines.ok_t")
    ok.analyse = lambda ctx: Result(title="OK", items=[Item(title="x")])
    bad = types.ModuleType("crashlab.engines.bad_t")
    bad.analyse = lambda ctx: 1 / 0
    monkeypatch.setitem(sys.modules, "crashlab.engines.ok_t", ok)
    monkeypatch.setitem(sys.modules, "crashlab.engines.bad_t", bad)
    out = run_all(_ctx(tmp_path), ("ok_t", "bad_t", "nope_t"))
    assert set(out) == {"ok_t", "bad_t"}
    assert out["ok_t"].engine == "ok_t" and not out["ok_t"].error
    assert "ZeroDivisionError" in out["bad_t"].error


def test_analyses_stored_and_served(tmp_path, monkeypatch):
    mod = types.ModuleType("crashlab.engines.demo_t")
    mod.analyse = lambda ctx: Result(title="Demo", summary="s", metrics={"files": len(ctx.graph.nodes)})
    monkeypatch.setitem(sys.modules, "crashlab.engines.demo_t", mod)
    monkeypatch.setattr("crashlab.api.app.run_all", lambda ctx: run_all(ctx, ("demo_t",)))
    c = TestClient(create_app(tmp_path / "data", scan=_fake_scan), base_url="http://127.0.0.1")
    imp = _up(c, _zip({"a.py": b"print(1)\n"})).json()["import_id"]
    rid = c.post("/runs", json={"import_id": imp}).json()["run_id"]
    lst = c.get(f"/runs/{rid}/analyses").json()
    assert [r["engine"] for r in lst] == ["demo_t"] and lst[0]["summary"] == "s"
    assert c.get(f"/runs/{rid}/analyses/demo_t").json()["title"] == "Demo"
    assert c.get(f"/runs/{rid}/analyses/missing").status_code == 404
    assert c.get(f"/runs/{'0' * 32}/analyses").status_code == 404
