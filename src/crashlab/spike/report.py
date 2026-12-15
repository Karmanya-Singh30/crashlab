"""Per-strategy precision/recall from data/labels.csv, as markdown: python -m crashlab.spike.report data
Strategies (a pair = one semgrep finding x one bandit finding in the same file):
  naive    : |sg_line - bd_line| <= 2
  cwe-only : sg and bd share a CWE id AND |sg_line - bd_line| <= 5
  full     : dedup.py rule: line ranges within +-2 AND (shared CWE OR equal category); stored as full_merged
"""
from __future__ import annotations

import csv
import math
import sys
from pathlib import Path


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def _d(r) -> int:
    return abs(int(r["sg_line"]) - int(r["bd_line"]))


PRED = {
    "naive (line diff <=2)": lambda r: _d(r) <= 2,
    "cwe-only (shared CWE, line diff <=5)": lambda r: bool(set(r["sg_cwe"].split(";")) & set(r["bd_cwe"].split(";")) - {""}) and _d(r) <= 5,
    "full (lines+category)": lambda r: r["full_merged"] == "1",
}


def table(rows: list[dict]) -> str:
    pos = sum(r["same_issue"] == "1" for r in rows)
    types = {(r["sg_rule"], r["bd_rule"].split(":")[0]) for r in rows}
    same_types = {(r["sg_rule"], r["bd_rule"].split(":")[0]) for r in rows if r["same_issue"] == "1"}
    out = [f"{len(rows)} pairs, {pos} truly same, {len(types)} distinct rule-pair types ({len(same_types)} with a same-issue pair)", "",
           "| strategy | merges | TP | FP | FN | precision (95% Wilson) | recall (95% Wilson) |", "|---|---|---|---|---|---|---|"]
    for name, f in PRED.items():
        tp = sum(f(r) and r["same_issue"] == "1" for r in rows)
        fp = sum(f(r) and r["same_issue"] != "1" for r in rows)
        fn = pos - tp
        (pl, ph), (rl, rh) = wilson(tp, tp + fp), wilson(tp, pos)
        p = f"{tp / (tp + fp):.2f} [{pl:.2f}, {ph:.2f}]" if tp + fp else "n/a"
        rc = f"{tp / pos:.2f} [{rl:.2f}, {rh:.2f}]" if pos else "n/a"
        out.append(f"| {name} | {tp + fp} | {tp} | {fp} | {fn} | {p} | {rc} |")
    return "\n".join(out)


def main(data: Path) -> str:
    rows = list(csv.DictReader((data / "labels.csv").open(encoding="utf8")))
    rnd = [r for r in rows if r["sample"] == "random"]
    parts = [("### Random sample (seeded, blind labels; headline)", rnd),
             ("### Random sample, pygoat excluded", [r for r in rnd if r["repo"] != "pygoat"]),
             ("### Spike universe (all +-5 pairs plus CWE matches in the original 10 repos; recall over this universe only)",
              [r for r in rows if r["sample"] == "spike"])]
    return "\n\n".join(f"{h}\n\n{table(rs)}" for h, rs in parts)


if __name__ == "__main__":
    print(main(Path(sys.argv[1])))
