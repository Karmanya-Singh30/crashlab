from crashlab.engines import Ctx
from crashlab.engines.quality import analyse
from crashlab.graph import build_graph

DUP = "".join(f"    total_{i} = compute_something_long({i}, 'abcdefghij')\n    use(total_{i})\n" for i in range(4))


def _run(tmp_path, files):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    return analyse(Ctx(tmp_path, build_graph(tmp_path), []))


def titles(res):
    return [i.title for i in res.items]


def test_quality(tmp_path):
    branches = "".join(f"    if x == {i}:\n        return {i}\n" for i in range(12))
    res = _run(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/a.py": "import os\nimport sys\nfrom pkg import b\n\n\ndef busy(x):\n" + branches + "    return sys.argv\n\n\n"
                    "def many(a, b, c, d, e, f, g):\n    unused = 1\n    return a\n\n\ndef dup():\n" + DUP,
        "pkg/b.py": "from pkg import a\n\n\ndef typed(x: int) -> int:\n    '''Doc.'''\n    return x\n\n\ndef dup():\n" + DUP,
        "broken.py": "def (:\n",
        "node_modules/x.py": "import os\n",
    })
    t = titles(res)
    assert "Complex function busy (complexity 13)" in t
    assert "Unused import os" in t and "Unused import sys" not in t
    assert "Many parameters in many (7)" in t
    assert "Unused variable unused in many" in t
    assert "Import cycle among 2 modules" in t
    assert any(x.startswith("Duplicated block") for x in t)
    m = res.metrics
    assert m["cycles"] == 1 and m["duplicate_blocks"] == 2 and m["files_skipped"] == 1
    assert m["max_complexity"] == 13 and m["files"] == 3
    assert 0 < m["typed_pct"] < 100
    assert res.items[0].severity == "medium"
