"""T14 benchmark. One command: uv run python scripts/benchmark.py [--osv]

Per repo in data/raw (read only): import_local -> run_scanners -> normalise -> enrich -> prioritise -> save_run.
Then a seeded random sample of normalised findings is tallied against scripts/benchmark_labels.csv
(hand labels, keyed repo|file|line|rule). With no labels file it draws the seeded sample; with one it reuses its keys.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from crashlab.advice.engine import enrich, prioritise
from crashlab.core.normalise import normalise
from crashlab.core.store import connect, save_run
from crashlab.findings import Severity
from crashlab.ingest.core import _rmtree, import_local
from crashlab.scanners.runner import NAMES, run_scanners

SEED, N = 20261215, 30
LABELS = ROOT / "scripts" / "benchmark_labels.csv"
SEVS = [s.value for s in reversed(list(Severity))]  # critical..info


def key(repo: str, f) -> str:
    return f"{repo}|{f.file}|{f.line}|{f.evidence[0].rule_id}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--osv", action="store_true", help="also run OSV (needs network)")
    ap.add_argument("--db", default=str(Path(tempfile.gettempdir()) / "crashlab-benchmark.sqlite"))
    a = ap.parse_args()
    names = tuple(n for n in NAMES if a.osv or n != "osv")
    Path(a.db).unlink(missing_ok=True)
    db = connect(a.db)
    rows, pool = [], []
    for repo in sorted(p for p in (ROOT / "data" / "raw").iterdir() if p.is_dir()):
        with tempfile.TemporaryDirectory(prefix="crashlab-bench-") as t:
            snap = import_local(repo, Path(t) / "snap")
            t0 = time.time()
            res = run_scanners(snap.root, names=names)
            secs = time.time() - t0
            fs = prioritise(enrich(normalise(res.findings)))
            save_run(db, repo.name, fs, res.errors)
            for f in fs:
                pool.append((repo.name, f, snap.root / f.file))
            sev = {s: sum(f.severity.value == s for f in fs) for s in SEVS}
            rows.append((repo.name, snap.file_count, res.errors, len(res.findings), len(fs), sev, secs, snap.root))
            _rmtree(snap.root)
    print(f"scanners run: {', '.join(names)}" + ("" if a.osv else "  (osv: not run)"))
    print("| repo | files | scanner errors | raw | normalised | " + " | ".join(SEVS) + " | scan s |")
    print("|" + "---|" * (6 + len(SEVS)))
    for n, fc, err, raw, nm, sev, secs, _ in rows:
        e = "; ".join(f"{k}: {v[:60]}" for k, v in err.items()) or "none"
        print(f"| {n} | {fc} | {e} | {raw} | {nm} | " + " | ".join(str(sev[s]) for s in SEVS) + f" | {secs:.0f} |")
    for label, fn in (("total", sum), ("median", statistics.median)):
        print(f"| **{label}** | {fn(r[1] for r in rows)} | | {fn(r[3] for r in rows)} | {fn(r[4] for r in rows)} | "
              + " | ".join(str(fn(r[5][s] for r in rows)) for s in SEVS) + " | |")
    print(f"\nrepos: {len(rows)}; findings saved to {a.db}")

    pool.sort(key=lambda x: key(x[0], x[1]))
    lab = {r["key"]: r for r in csv.DictReader(LABELS.open(encoding="utf-8"))} if LABELS.exists() else {}
    if lab:  # frozen sample: scanner output drifted by a few findings between runs (see docs), so a redraw would shift picks
        by_key = {key(r, f): (r, f, p) for r, f, p in pool}
        sample = [by_key[k] for k in lab if k in by_key]
        print(f"sample: {len(sample)} of {len(lab)} frozen keys found in this run's {len(pool)} normalised findings")
    else:
        sample = random.Random(SEED).sample(pool, min(N, len(pool)))
        print(f"sample: {len(sample)} of {len(pool)} normalised findings, seed {SEED}; label them in {LABELS.name}")
    if not lab:
        return
    keys = [key(r, f) for r, f, _ in sample]
    tally = {v: sum(lab[k]["label"] == v for k in keys) for v in ("TP", "FP", "unclear")}
    print(json.dumps({"labelled_in_run": len(keys), "absent_from_run": len(lab) - len(keys), **tally}))
    by_src: dict[str, dict[str, int]] = {}
    for (r, f, _), k in zip(sample, keys):
        d = by_src.setdefault("+".join(f.detection_sources), {"TP": 0, "FP": 0, "unclear": 0})
        d[lab[k]["label"]] += 1
    print("by detection source:", json.dumps(by_src))
    print("sample findings in test code:", sum("test" in r_f[1].file.lower().split("/")[-1] or "/tests/" in "/" + r_f[1].file for r_f in sample))


if __name__ == "__main__":
    main()
