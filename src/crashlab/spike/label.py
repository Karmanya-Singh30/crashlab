"""Ground-truth labels for data/candidates.csv. I read the code at file:line for every distinct
(semgrep rule, bandit rule) pair and recorded whether both point at the same underlying issue
instance; this table applies those judgements to every instance. Output: data/labels.csv."""
from __future__ import annotations

import csv
import sys
from pathlib import Path

from crashlab.spike.sample import draw

# (semgrep rule-id substring, bandit test id, max line distance) -> same issue. Anything not listed -> different.
SAME = [
    ("avoid_app_run_with_bad_host", "B104", 0), ("debug-enabled", "B201", 0),
    ("insecure-hash-algorithm", "B324", 0), ("md5-used-as-password", "B324", 0),
    ("subprocess", "B602", 5), ("subprocess", "B603", 5), ("eval", "B307", 5),
    ("yaml", "B506", 0), ("sql", "B608", 5),
]
# jwt secret flagged at the jwt.encode call; same issue only for the B105 literal that call uses.
JWT_SECRET = {("pygoat", "dockerized_labs/sec_misconfig/app.py", 98), ("vulpy", "good/libapi.py", 10)}


def judge(r: dict) -> tuple[int, str]:
    sg, bd = r["sg_rule"], r["bd_rule"].split(":")[0]
    d = abs(int(r["sg_line"]) - int(r["bd_line"]))
    if "jwt-python-hardcoded-secret" in sg and bd == "B105":
        return int((r["repo"], r["file"], int(r["bd_line"])) in JWT_SECRET), "jwt secret literal vs other literal"
    for s, b, maxd in SAME:
        if s in sg and bd == b and d <= maxd:
            return 1, f"{s} ~ {b}"
    return 0, "different issue on same/nearby code"


# Random sample (sample.draw, seed in sample.py), labelled blind: I read the code at file:line from a sheet
# listing only repo/file/lines/rule ids, before any strategy output was shown. Index -> 0 for "different
# issue"; every other index in 0..59 is "same issue". Keys are checked against the stored sheet at build time.
RANDOM_DIFFERENT = {5, 9, 10, 11, 14, 19, 32, 34, 37, 40, 41, 58}
SPIKE_REPOS = {"pygoat", "vulpy", "Flaskex", "Vulnerable-Flask-App", "microblog", "flask-boilerplate",
               "full-stack-fastapi-template", "nanoGPT", "requests", "sherlock"}


def main(data: Path) -> None:
    rows = list(csv.DictReader((data / "candidates.csv").open(encoding="utf8")))
    out = [(r, "spike", *judge(r)) for r in rows if r["repo"] in SPIKE_REPOS]
    picked = draw(rows)
    assert len(picked) == 60
    out += [(r, "random", int(i not in RANDOM_DIFFERENT), "blind hand label") for i, r in enumerate(picked)]
    with (data / "labels.csv").open("w", newline="", encoding="utf8") as fh:
        w = csv.writer(fh)
        w.writerow([*rows[0].keys(), "same_issue", "reason", "sample"])
        for r, sample, same, why in out:
            w.writerow([*r.values(), same, why, sample])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
