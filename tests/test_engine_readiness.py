from crashlab.engines import Ctx
from crashlab.engines.readiness import analyse
from crashlab.findings import Finding
from crashlab.graph import build_graph


def _run(tmp_path, files, findings=()):
    for name, src in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    return analyse(Ctx(tmp_path, build_graph(tmp_path), list(findings)))


def titles(res):
    return [i.title for i in res.items]


def test_empty_repo_is_missing(tmp_path):
    res = _run(tmp_path, {"a.py": "print('x')\n"})
    t = titles(res)
    assert "MISSING: CI config" in t and "MISSING: tests present" in t and "MISSING: logging" in t
    assert all(i.severity != "high" for i in res.items)
    assert "not a readiness certificate" in res.summary
    assert res.metrics["passed"] + res.metrics["missing"] == res.metrics["checks"]


def test_well_equipped_repo(tmp_path):
    res = _run(tmp_path, {
        "README.md": "hi", "LICENSE": "MIT", "uv.lock": "",
        ".github/workflows/ci.yml": "on: push\n", "pyproject.toml": "[tool.mypy]\nstrict = true\n",
        "Dockerfile": "FROM python\nUSER app\nHEALTHCHECK CMD true\n",
        "tests/test_a.py": "def test_a():\n    pass\n",
        "app.py": "import logging\nimport os\nimport requests\n\n\n@app.get('/health')\ndef h():\n    requests.get('http://x', timeout=3)\n    return os.environ\n",
        "bad.py": "try:\n    pass\nexcept:\n    pass\n",
        "broken.py": "def (:\n",
        "node_modules/x.py": "except:\n",
    })
    t = titles(res)
    for label in ("logging", "health endpoint", "CI config", "Dockerfile non-root USER", "Dockerfile HEALTHCHECK",
                  "tests present", "documentation", "license", "dependency pinning", "timeouts", "type checking config"):
        assert f"PASS: {label}" in t, label
    assert "MISSING: error handling" in t
    assert res.metrics["unreadable_files"] == 1


def test_secret_finding_is_high(tmp_path):
    f = Finding.model_construct(file="a.py", line=1, category="hardcoded-secret")
    res = _run(tmp_path, {"a.py": "x = 1\n"}, [f])
    assert res.items[0].title == "RISK: secrets found by scanners" and res.items[0].severity == "high"
