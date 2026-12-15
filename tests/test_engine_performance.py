from crashlab.engines import STATIC, Ctx
from crashlab.engines.performance import analyse
from crashlab.graph import build_graph

SRC = '''import re
import time
import pandas
import requests


async def handler(rows):
    time.sleep(1)
    requests.get("http://x")
    open("f")


def work(items, cur, session, Model, f):
    out = ""
    for a in items:
        for b in items:
            for c in b:
                pass
    for i in items:
        cur.execute("select 1")
        Model.objects.get(id=i)
        out += "x"
        re.compile("a")
        if i in [1, 2]:
            pass
        f.read()
    return out
'''


def _run(root):
    return analyse(Ctx(root, build_graph(root), []))


def test_patterns(tmp_path):
    (tmp_path / "a.py").write_text(SRC)
    (tmp_path / "bad.py").write_text("def (:\n")
    (tmp_path / "requirements.txt").write_text("numpy==1.0\nopencv-python\n")
    res = _run(tmp_path)
    assert res.label == STATIC and res.title == "Performance (static)"
    titles = {i.title for i in res.items}
    assert "Nested loops, depth 3" in titles and "Nested loops, depth 2" not in titles
    nest = next(i for i in res.items if i.title == "Nested loops, depth 3")
    assert nest.severity == "medium" and "outer one" not in nest.detail
    assert {"Blocking call in async function: time.sleep", "Blocking call in async function: requests.get",
            "Blocking call in async function: open"} <= titles
    assert "Query inside a loop: cur.execute" in titles and "Query inside a loop: Model.objects.get" in titles
    assert {"String += in a loop", "re.compile inside a loop", "Whole-file read inside a loop",
            "Membership test on a list literal in a loop"} <= titles
    assert {"Heavy dependency: pandas", "Heavy dependency: numpy", "Heavy dependency: cv2"} <= titles
    m = res.metrics
    assert (m["files"], m["unparsed_files"], m["nested_loops"]) == (1, 1, 1)
    assert (m["blocking_in_async"], m["n_plus_one_suspects"], m["heavy_deps"]) == (3, 2, 3)
    assert res.items[0].severity == "high"


def test_self_comparison_note(tmp_path):
    (tmp_path / "a.py").write_text("def f(xs):\n    return [1 for a in xs for b in xs]\n")
    res = _run(tmp_path)
    assert res.items[0].title == "Nested loops, depth 2" and "outer one" in res.items[0].detail
