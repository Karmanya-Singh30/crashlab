import csv
from pathlib import Path

from crashlab.spike.adapters import category_for
from crashlab.spike.report import wilson

DATA = Path(__file__).parent.parent / "data"


def test_bad_host_maps_to_bind_all():
    assert category_for("x.avoid_app_run_with_bad_host") == category_for("B104:hardcoded_bind_all_interfaces") == "bind-all"


def test_wilson_known_value():
    assert abs(wilson(0, 10)[1] - 0.2775) < 1e-3  # textbook Wilson upper bound for 0/10


def test_labels_sample_shape():
    rows = list(csv.DictReader((DATA / "labels.csv").open(encoding="utf8")))
    rnd = [r for r in rows if r["sample"] == "random"]
    assert len(rnd) == 60 and sum(r["repo"] == "pygoat" for r in rnd) <= 20
