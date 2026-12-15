"""AI/ML review (static): heuristic checks for leakage, splits, seeds, unsafe loading. Predicted, not measured; nothing is run."""
from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path

from crashlab.engines import STATIC, Ctx, Item, Result

TITLE = "AI/ML Review"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000
MAX_ITEMS = 200
SEV = ("critical", "high", "medium", "low", "info")
ML_LIBS = {"sklearn", "torch", "tensorflow", "keras", "xgboost", "lightgbm", "pandas", "numpy", "transformers", "jax"}
PREPROC = re.compile(r"scal|imput|encod|pca|vectoriz|normaliz|transformer|standardiz", re.IGNORECASE)
SEED_RE = re.compile(r"random\.seed|np\.random\.seed|numpy\.random\.seed|manual_seed|set_seed|random_state\s*=|default_rng|seed_everything")
CLASSIF = re.compile(r"Classifier|LogisticRegression|SVC|accuracy|f1_score|precision|recall|roc_auc|classification", re.IGNORECASE)
DATA_READERS = ("read_csv", "read_parquet", "read_excel", "read_json", "loadtxt", "genfromtxt", "load", "open")
ABS_PATH = re.compile(r"^(/|[A-Za-z]:[\\/]|\\\\)")
METRICS = {"score", "accuracy_score", "f1_score", "precision_score", "recall_score", "r2_score", "mean_squared_error",
           "roc_auc_score", "evaluate"}
SEARCH = re.compile(r"GridSearchCV|RandomizedSearchCV|HalvingGridSearchCV|BayesSearchCV")
MISSING_RE = re.compile(r"dropna|fillna|isna|isnull|Imputer|interpolate")


def _dotted(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return f"{_dotted(n.value)}.{n.attr}"
    if isinstance(n, ast.Call):
        return _dotted(n.func)
    return "?"


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_true(n) -> bool:
    return isinstance(n, ast.Constant) and n.value is True


def _args_text(call: ast.Call) -> str:
    return " ".join(ast.unparse(a) for a in call.args)


def _source(path: Path) -> tuple[str, bool] | None:
    """Python source text for a .py file or the code cells of a notebook; None if unreadable."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix != ".ipynb":
            return raw, False
        cells = json.loads(raw).get("cells", [])
        parts = []
        for c in cells:
            if c.get("cell_type") == "code":
                src = c.get("source", "")
                src = "".join(src) if isinstance(src, list) else str(src)
                # IPython magics and shell escapes are not Python
                parts.append("\n".join("" if ln.lstrip().startswith(("%", "!")) else ln for ln in src.splitlines()))
        return "\n\n".join(parts), True
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def _check_file(rel: str, tree: ast.AST, text: str, out: list[Item], counts: dict) -> None:
    def add(title, sev, line, detail, kind=""):
        out.append(Item(title=title, severity=sev, path=rel, line=line, detail=detail))
        if kind:
            counts[kind] += 1

    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    calls.sort(key=lambda c: c.lineno)
    split_lines = [c.lineno for c in calls if _dotted(c.func).endswith("train_test_split")]
    first_split = min(split_lines) if split_lines else None
    fitted: set[str] = set()
    searches = {t.id for a in ast.walk(tree) if isinstance(a, ast.Assign) and isinstance(a.value, ast.Call)
                and SEARCH.search(_dotted(a.value.func)) for t in a.targets if isinstance(t, ast.Name)}
    for c in calls:
        name, attr = _dotted(c.func), (c.func.attr if isinstance(c.func, ast.Attribute) else "")
        recv = _dotted(c.func.value) if isinstance(c.func, ast.Attribute) else ""
        args = _args_text(c)
        # --- leakage / preprocessing ---
        if attr in ("fit", "fit_transform") and PREPROC.search(recv):
            fitted.add(recv)
            if "test" in args.lower():
                add("Possible leakage: preprocessor fitted on test data", "medium", c.lineno,
                    f"`{recv}.{attr}({args})` looks like it fits on test data. Fit on training data only, then call transform on test.",
                    "leakage")
            elif first_split is not None and c.lineno < first_split and "train" not in args.lower():
                add("Possible leakage: preprocessor fitted before train/test split", "medium", c.lineno,
                    f"`{recv}.{attr}` looks like it runs on the full dataset before the split at line {first_split}, "
                    "so test statistics could leak into training.", "leakage")
        elif attr == "transform" and "test" in args.lower() and fitted and recv not in fitted:
            add("Possible preprocessing mismatch", "low", c.lineno,
                f"`{recv}.transform` is applied to test data but looks different from the fitted preprocessor(s): "
                f"{', '.join(sorted(fitted))}.")
        # --- splits ---
        if name.endswith("train_test_split"):
            if _kw(c, "random_state") is None:
                add("Split without random_state", "low", c.lineno, "train_test_split has no random_state, so results could vary between runs.")
            sh = _kw(c, "shuffle")
            if isinstance(sh, ast.Constant) and sh.value is False:
                add("Split with shuffle=False", "info", c.lineno, "Fine for time series; for other data the split could be biased by row order.")
            if _kw(c, "stratify") is None and CLASSIF.search(text):
                add("Split without stratify", "low", c.lineno, "The data looks like classification; stratify could keep class ratios equal in both parts.")
        if (attr in METRICS or name.split(".")[-1] in METRICS) and re.search(r"train", args, re.IGNORECASE) \
                and not re.search(r"test|val", args, re.IGNORECASE):
            add("Possible evaluation on training data", "low", c.lineno,
                f"`{name}({args})` looks like it scores the training set, which usually overstates quality.")
        # --- test-set tuning ---
        if attr == "fit" and recv in searches and "test" in args.lower():
            add("Possible tuning on the test set", "medium", c.lineno,
                f"`{recv}.fit({args})` looks like a hyper-parameter search run on test data. Tune on validation folds instead.", "leakage")
        # --- unsafe loading ---
        unsafe = None
        if name in ("pickle.load", "pickle.loads", "cPickle.load", "dill.load", "cloudpickle.load"):
            unsafe = ("high", "unpickling can run arbitrary code")
        elif name == "joblib.load":
            unsafe = ("medium", "joblib files are pickles and can run arbitrary code")
        elif name == "torch.load" and not _is_true(_kw(c, "weights_only")):
            unsafe = ("medium", "torch.load without weights_only=True unpickles and could run arbitrary code")
        elif name == "yaml.load":
            ld = _kw(c, "Loader") or (c.args[1] if len(c.args) > 1 else None)
            if ld is None or "Safe" not in ast.unparse(ld):
                unsafe = ("high", "yaml.load without a safe loader could construct arbitrary objects")
        if unsafe:
            add(f"Unsafe model/data loading: {name}", unsafe[0], c.lineno,
                f"Possible risk: {unsafe[1]}. Only load files you trust.", "unsafe")
        if _is_true(_kw(c, "trust_remote_code")):
            add("trust_remote_code=True", "medium", c.lineno,
                "Possible risk: this downloads and runs code from the model repository. Pin a revision and review it.", "unsafe")
        # --- hard-coded absolute data paths ---
        if name.split(".")[-1] in DATA_READERS and c.args:
            a0 = c.args[0]
            if isinstance(a0, ast.Constant) and isinstance(a0.value, str) and ABS_PATH.match(a0.value):
                add("Hard-coded absolute data path", "low", c.lineno, "Looks like a machine-specific path; use a relative or configurable path.")


def analyse(ctx: Ctx) -> Result:
    libs = sorted(set(ctx.graph.external) & ML_LIBS)
    if not libs:
        return Result(title=TITLE, label=STATIC, summary="No ML code detected", metrics={}, items=[])
    items: list[Item] = []
    counts = {"leakage": 0, "unsafe": 0}
    ml_files = notebooks = skipped = 0
    all_text: list[str] = []
    reads_csv = False
    for root, dirs, files in os.walk(ctx.repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(root) / f
            if p.suffix not in (".py", ".ipynb"):
                continue
            try:
                if p.stat().st_size > MAX_BYTES:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue
            got = _source(p)
            if got is None:
                skipped += 1
                continue
            text, is_nb = got
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError):
                skipped += 1
                continue
            rel = p.relative_to(ctx.repo).as_posix()
            notebooks += is_nb
            all_text.append(text)
            if any(
                (isinstance(n, ast.Import) and any(a.name.split(".")[0] in ML_LIBS for a in n.names))
                or (isinstance(n, ast.ImportFrom) and n.module and n.level == 0 and n.module.split(".")[0] in ML_LIBS)
                for n in ast.walk(tree)
            ):
                ml_files += 1
            reads_csv = reads_csv or "read_csv" in text
            _check_file(rel, tree, text, items, counts)
    joined = "\n".join(all_text)
    seeds = bool(SEED_RE.search(joined))
    if not seeds:
        items.append(Item(title="No random seed found", severity="medium",
                          detail="No random.seed, np.random.seed, torch.manual_seed, set_seed or random_state was found, "
                                 "so results looks hard to reproduce."))
    if reads_csv and not MISSING_RE.search(joined):
        items.append(Item(title="No missing-value handling found", severity="low",
                          detail="read_csv is used but no dropna, fillna, isna or imputer was found. Possible NaN issues in training."))
    items.sort(key=lambda i: SEV.index(i.severity))
    n = len(items)
    summary = f"{n} possible ML issue(s) across {ml_files} ML file(s); heuristics only, please review."
    if n > MAX_ITEMS:
        items = items[:MAX_ITEMS]
        summary += f" Showing the {MAX_ITEMS} most severe."
    return Result(title=TITLE, label=STATIC, summary=summary, items=items, metrics={
        "ml_files": ml_files, "notebooks": notebooks, "libs": ", ".join(libs), "leakage_suspects": counts["leakage"],
        "unsafe_loads": counts["unsafe"], "seeds_set": "yes" if seeds else "no", "skipped_files": skipped})
