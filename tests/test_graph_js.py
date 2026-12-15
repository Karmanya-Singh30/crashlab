from pathlib import Path

import pytest

from crashlab.graph import build_graph
from crashlab.graph.whatif import DeleteFile, RemoveDependency, what_if

FILES = {
    "web/a.ts": "import { x, y as z } from './b';\nimport def, * as ns from './c.js';\nimport 'side';\n"
                "import fs from 'node:fs';\nimport path from 'path';\nimport {u} from '@scope/pkg/deep';\n",
    "web/b.ts": "export function x() {}\nexport const k = 1;\nexport default class B {}\n",
    "web/c.ts": "export * from './lib';\nconst r = require('react');\nconst m = () => import('./b');\n",
    "web/lib/index.js": "export class L {}\n",
    "web/node_modules/dep/index.js": "import 'ignored';\n",
    "web/css.js": "import './style.css';\nimport '../../outside';\n",
}


@pytest.fixture
def graph(tmp_path: Path):
    for rel, text in FILES.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return build_graph(tmp_path)


def test_nodes_defines_and_skipped_dirs(graph):
    by = {n.path: n for n in graph.nodes}
    assert "web/node_modules/dep/index.js" not in by
    assert by["web/b.ts"].defines == ["default", "k", "x"] and by["web/b.ts"].module == "web/b"


def test_edges_resolve_names_and_externals(graph):
    e = {(x.source, x.target): x for x in graph.edges}
    assert e["web/a.ts", "web/b.ts"].names == ["x", "y"]
    assert e["web/a.ts", "web/c.ts"].names == ["*", "default"]  # './c.js' resolves to c.ts
    assert e["web/c.ts", "web/lib/index.js"].names == ["*"]  # directory index
    assert e["web/c.ts", "web/b.ts"].external is False  # dynamic import
    assert e["web/c.ts", "react"].external and e["web/a.ts", "@scope/pkg"].external
    assert set(graph.external) == {"react", "side", "@scope/pkg"}  # node builtins ignored
    assert not any(x.source == "web/css.js" for x in graph.edges)  # css and climbing paths are dropped


def test_what_if_delete_file_and_remove_dependency(graph):
    r = what_if(graph, [], DeleteFile(kind="delete_file", path="web/b.ts"))
    assert r.direct == ["web/a.ts", "web/c.ts"]
    r = what_if(graph, [], DeleteFile(kind="delete_file", path="web/lib/index.js"))
    assert r.direct == ["web/c.ts"] and r.transitive == ["web/a.ts"]
    r = what_if(graph, [], RemoveDependency(kind="remove_dependency", name="react"))
    assert r.direct == ["web/c.ts"] and r.transitive == ["web/a.ts"]


def test_python_only_repo_unchanged(tmp_path: Path):
    (tmp_path / "m.py").write_text("import os\n", encoding="utf-8")
    g = build_graph(tmp_path)
    assert [n.path for n in g.nodes] == ["m.py"] and g.external == []
