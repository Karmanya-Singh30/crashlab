"""Spike driver: python -m crashlab.spike.run data  -> counts and data/candidates.csv (pairs to hand-label)."""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from crashlab.spike.adapters import bandit_findings, semgrep_findings
from crashlab.spike.dedup import STRATEGIES, compatible, cross_pairs, dedup, near


def load(data: Path):
    for sg in sorted((data / "scan").glob("*.semgrep.json")):
        repo = sg.name.removesuffix(".semgrep.json")
        s = semgrep_findings(json.loads(sg.read_text("utf8")), repo)
        b = bandit_findings(json.loads((data / "scan" / f"{repo}.bandit.json").read_text("utf8")), repo)
        yield repo, s, b


def main(data: Path) -> None:
    rows, tot = [], {k: 0 for k in STRATEGIES}
    print("repo semgrep bandit", *STRATEGIES, "merged_out")
    for repo, s, b in load(data):
        allf = s + b
        assert len({f.id for f in allf}) == len(allf), f"id collision in {repo}"
        n = {k: len(cross_pairs(allf, k)) for k in STRATEGIES}
        for k, v in n.items():
            tot[k] += v
        print(repo, len(s), len(b), *n.values(), len(allf) - len(dedup(allf, "full")))
        full = {(a.id, c.id) for a, c in cross_pairs(allf, "full")}
        # universe to label: same-file pairs within +-5 lines, plus any pair the CWE-only baseline merges
        for a, c in ((x, y) for x in s for y in b if x.file == y.file and (near(x, y, 5) or compatible(x, y))):
            rows.append([repo, a.file, a.line, c.line, a.evidence[0].rule_id, c.evidence[0].rule_id,
                         ";".join(a.cwe), ";".join(c.cwe), int((a.id, c.id) in full), int(near(a, c)),
                         int(compatible(a, c)), int(near(a, c, 5))])
    print("TOTAL pairs", tot, "candidates(+-5)", len(rows))
    with (data / "candidates.csv").open("w", newline="", encoding="utf8") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "file", "sg_line", "bd_line", "sg_rule", "bd_rule", "sg_cwe", "bd_cwe", "full_merged", "near2", "compat", "near5"])
        w.writerows(rows)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
