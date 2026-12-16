"""Capture the static demo for GitHub Pages from a running API: python scripts/make_demo.py RUN_ID [API_URL].

Writes web/demo/*.json (run, findings, graph, analyses, roadmap, regression tests, tutor lessons and a
what-if answer for every file and third-party package). web/demo.js serves them in place of the API.
Re-run it after changing the scanners or the engines, then commit web/demo/.
"""
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

RUN = sys.argv[1]
API = (sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8000").rstrip("/")
OUT = Path(__file__).resolve().parent.parent / "web" / "demo"


def call(path, body=None):
    req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return {"error": e.code}


def put(name, data):
    (OUT / name).write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")


OUT.mkdir(exist_ok=True)
base = f"/runs/{RUN}"
run, findings, graph = call(base), call(base + "/findings"), call(base + "/graph")
put("run.json", run)
put("findings.json", findings)
put("graph.json", graph)
put("roadmap.json", call(base + "/roadmap"))
put("regression-tests.json", call(base + "/regression-tests"))
analyses = call(base + "/analyses")
put("analyses.json", analyses)
engines = analyses
for a in engines:
    eng = a["engine"]
    put(f"analysis-{eng}.json", call(f"{base}/analyses/{eng}"))
put("tutor.json", {f"{i}:{lv}": call(f"{base}/tutor/{i}?level={lv}")
                   for i in range(len(findings)) for lv in ("beginner", "intermediate", "advanced")})
whatif = {}
for n in graph["nodes"]:
    whatif["delete_file:" + n["path"]] = call(base + "/what-if", {"kind": "delete_file", "path": n["path"]})
for name in sorted({e["target"] for e in graph["edges"] if e.get("external")}):
    whatif["remove_dependency:" + name] = call(base + "/what-if", {"kind": "remove_dependency", "name": name})
put("whatif.json", whatif)
(OUT / "report.md").write_bytes(urllib.request.urlopen(API + base + "/report.md", timeout=60).read())
(OUT / "run_id.txt").write_text(RUN, encoding="utf-8")
print("run", RUN, "findings", len(findings), "files", len(graph["nodes"]), "whatif", len(whatif))
