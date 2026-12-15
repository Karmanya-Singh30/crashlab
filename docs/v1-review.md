> Status 2026-12-16: repro run by hand. Confirmed: #1 (namespace dir false negative), #3 (re-export signature miss), #7 (subclass users missed). #1 and #2 fixed (fe9a787). #3 re-exports via __init__ now followed, #4 subclass gap stated in limits (not followed), #5 error names import names seen, #6 TYPE_CHECKING/function-local note now on every result. #7-#10 open (minor).
> Update: #7 (non-Python references listed as referenced_by), #8 (root __init__ now reported as not parsed), #9 (label pinned with Literal + test), #4 subclasses now followed as possible. #10 stays a flagged UI cut.

# v1 review: What-If / Blast Radius (ADR-006 certainty)

CAVEAT: this session had no shell tool, so nothing was executed. Repro scripts are written but UNRUN: <scratchpad>/repro.py (stdlib + crashlab, run `python repro.py`). Results below are traced by hand from the code, so run the script to confirm them.

Verified OK by reading: the label is a default field on the server model (whatif.py:81) and cannot be set by a client. The UI shows it on every result (app.js:291, 255). Cycles are safe (`_closure` seen-set, whatif.py:93). Relative-import base maths (core.py:51) and finding paths (repo-relative, forward slashes, findings.py:55) match node keys.

## Critical
1. Namespace packages (dirs without `__init__.py`) are mis-resolved. core.py:76,41: `ns/a.py` is named `a`, so `import ns.a` and `from ns import a` find no internal match (core.py:59). They become EXTERNAL dep `ns` (core.py:107). Predicted repro (case 2): delete_file `ns/a.py` returns direct=[], and the UI says "No other module is predicted to break: nothing in the graph imports this" (app.js:270). That is a false "nothing affected". The bogus `ns` also shows up in the removable-dependency list.
2. The empty-result sentence at app.js:270 is an unconditional claim. The limits (dynamic imports, skipped files, re-exports) only appear at the bottom of the page (app.js:278), below the table and graph. Predicted repro (case 9, `__import__('a')`): delete a.py gives "nothing in the graph imports this". Put the caveat inline with that sentence, e.g. "no static importer found".

## Important
3. change_signature does not follow re-exports (whatif.py:149-151, 154). `pkg/__init__` has `from .a import f` and b.py has `from pkg import f`. Predicted (case 1): direct=[pkg/__init__.py], b.py is missing, and the UI shows "0 transitive" as if measured (app.js:269). The limit text is only at the page bottom. Fix: for signature, take the closure through importers that re-export the name, or hide the transitive count and print "not computed".
4. Class signature change ignores subclasses (whatif.py:151 `transitive = set()`). With `class L(K)` in b.py and `L(1)` in c.py, c.py is missing. No limit text mentions subclasses.
5. remove_dependency wants the import name. A distribution name such as PyYAML gives 404 "not a third-party import in this run" (whatif.py:126-127), with no hint to use `yaml`. `import google.cloud.x` collapses to top-level `google` (core.py:107), so unrelated google-* distributions are conflated (over-prediction, not a false negative).
6. The TYPE_CHECKING / function-local note is added only for delete_file (whatif.py:143). The other two kinds omit it, so the limits list is uneven. The false-negative paths (importlib, `__import__`, `exec`, plugin entry points, string-configured modules) are one generic line (whatif.py:104).

## Minor
7. Findings and entry points map only to .py graph nodes (whatif.py:160, 169). Deleting a script that a Dockerfile, CI file or Makefile runs shows no affected findings. Entry points come from `_scan_py` only.
8. Root `__init__.py` is dropped (core.py:84), so its imports and re-exports create no edges.
9. `WhatIfResult.label` is `str`, not `Literal` (whatif.py:81), and the UI renders `result.label || LABEL` (app.js:291). Harmless today, but pin it with Literal[LABEL] plus an API test.
10. The graph is cut at 40 nodes per column (app.js:233, 255). It is flagged, so this is fine. GET /runs/{id}/graph (app.py:195) is the raw graph, not a prediction, and is unlabelled by design.
