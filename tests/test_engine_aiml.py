import json

from crashlab.engines import STATIC, Ctx
from crashlab.engines.aiml import analyse
from crashlab.graph import build_graph

TRAIN = '''
import pandas as pd
import pickle, torch, yaml
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.linear_model import LogisticRegression
df = pd.read_csv("/home/me/data.csv")
scaler = StandardScaler()
X = scaler.fit_transform(df)
X_train, X_test, y_train, y_test = train_test_split(X, y)
m = pickle.load(open("m.pkl", "rb"))
w = torch.load("w.pt")
c = yaml.load(open("c.yml"))
gs = GridSearchCV(LogisticRegression(), {})
gs.fit(X_test, y_test)
print(m.score(X_train, y_train))
'''


def run(root):
    return analyse(Ctx(root, build_graph(root), []))


def test_no_ml(tmp_path):
    (tmp_path / "a.py").write_text("import os\n")
    r = run(tmp_path)
    assert r.summary == "No ML code detected" and not r.items and r.label == STATIC


def test_checks(tmp_path):
    (tmp_path / "train.py").write_text(TRAIN)
    r = run(tmp_path)
    titles = {i.title for i in r.items}
    for t in ("Possible leakage: preprocessor fitted before train/test split", "Split without random_state",
              "Split without stratify", "Unsafe model/data loading: pickle.load", "Unsafe model/data loading: torch.load",
              "Unsafe model/data loading: yaml.load", "Hard-coded absolute data path", "Possible tuning on the test set",
              "Possible evaluation on training data", "No random seed found", "No missing-value handling found"):
        assert t in titles, t
    assert r.metrics["seeds_set"] == "no" and r.metrics["unsafe_loads"] == 3 and r.metrics["leakage_suspects"] == 2
    assert r.items[0].severity == "high"


def test_notebook_and_safe(tmp_path):
    nb = {"cells": [{"cell_type": "code", "source": ["%matplotlib inline\n", "import numpy as np\n", "import torch\n",
                                                     "np.random.seed(0)\n", "torch.load('w', weights_only=True)\n"]}]}
    (tmp_path / "a.py").write_text("import numpy\n")
    (tmp_path / "n.ipynb").write_text(json.dumps(nb))
    r = run(tmp_path)
    assert r.metrics["notebooks"] == 1 and r.metrics["seeds_set"] == "yes" and r.metrics["unsafe_loads"] == 0
