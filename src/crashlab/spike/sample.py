"""Seeded random sample of cross-scanner pairs within +-5 lines, for blind labelling.
python -m crashlab.spike.sample data -> prints blind sheet (no strategy columns) as CSV to stdout."""
from __future__ import annotations

import csv
import random
import sys
from pathlib import Path

SEED, N_PYGOAT, N_OTHER = 20261215, 20, 40  # pygoat capped at a third


def draw(rows: list[dict]) -> list[dict]:
    u = [r for r in rows if r["near5"] == "1"]
    rng = random.Random(SEED)
    py = [r for r in u if r["repo"] == "pygoat"]
    ot = [r for r in u if r["repo"] != "pygoat"]
    return rng.sample(py, N_PYGOAT) + rng.sample(ot, N_OTHER)


if __name__ == "__main__":
    rows = list(csv.DictReader((Path(sys.argv[1]) / "candidates.csv").open(encoding="utf8")))
    w = csv.writer(sys.stdout, lineterminator="\n")
    for i, r in enumerate(draw(rows)):
        w.writerow([i, r["repo"], r["file"], r["sg_line"], r["bd_line"], r["sg_rule"], r["bd_rule"]])
