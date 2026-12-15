import sqlite3

from crashlab.engines import Ctx
from crashlab.engines.testing import analyse
from crashlab.graph import build_graph


def _run(root):
    return analyse(Ctx(root, build_graph(root), []))


def _repo(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("")
    (tmp_path / "pkg" / "a.py").write_text("def f():\n    return 1\n")
    (tmp_path / "pkg" / "b.py").write_text("def g():\n    return 2\n")
    (tmp_path / "pkg" / "c.py").write_text("from pkg import b\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text(
        "import pytest\nfrom pkg import a\n\n"
        "def test_ok():\n    assert a.f() == 1\n\n"
        "def test_noassert():\n    a.f()\n\n"
        "def test_true():\n    assert True\n\n"
        "def test_pass():\n    pass\n\n"
        "def test_raises():\n    with pytest.raises(ValueError):\n        int('x')\n\n"
        "@pytest.mark.skip\ndef test_skipped():\n    assert 1 == 1\n")
    return tmp_path


def test_weak_and_untested(tmp_path):
    res = _run(_repo(tmp_path))
    titles = {i.title for i in res.items}
    assert "Test has no assertion: test_noassert" in titles
    assert "Test only asserts a constant: test_true" in titles
    assert "Test does nothing: test_pass" in titles
    assert "Skipped or xfail test: test_skipped" in titles
    assert "Test has no assertion: test_ok" not in titles
    assert "Test has no assertion: test_raises" not in titles
    untested = {i.path for i in res.items if i.title.startswith("No test imports")}
    assert untested == {"pkg/b.py", "pkg/c.py"}  # a is imported by the test; b and c are not
    m = res.metrics
    assert m["test_files"] == 1 and m["test_functions"] == 6
    assert m["assert_free_tests"] == 3 and m["skipped_tests"] == 1
    assert m["frameworks"] == "pytest"
    assert "no coverage data" in res.summary and "coverage_pct" not in m


def test_js_and_coverage(tmp_path):
    (tmp_path / "package.json").write_text('{"devDependencies": {"jest": "1"}}')
    (tmp_path / "x.test.js").write_text("it('a', () => {});\ntest.skip('b', () => {});\n")
    (tmp_path / "coverage.json").write_text('{"totals": {"percent_covered": 71.46}}')
    res = _run(tmp_path)
    assert res.metrics["frameworks"] == "jest" and res.metrics["test_functions"] == 1
    assert res.metrics["skipped_tests"] == 1 and res.metrics["coverage_pct"] == 71.5


def test_dotcoverage_has_no_pct(tmp_path):
    con = sqlite3.connect(tmp_path / ".coverage")
    con.execute("create table line_bits (file_id integer, context_id integer, numbits blob)")
    con.execute("insert into line_bits values (1, 1, ?)", (bytes([0b111]),))
    con.commit()
    con.close()
    res = _run(tmp_path)
    assert res.metrics["coverage_executed_lines"] == 3 and "coverage_pct" not in res.metrics
