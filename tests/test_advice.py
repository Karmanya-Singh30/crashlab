from crashlab.advice.engine import ALTERNATIVES, KB, enrich, prioritise
from crashlab.findings import Evidence, Finding
from crashlab.spike.adapters import CATEGORY_RULES


def _f(sev="high", conf="high", file="a.py", line=1, cat="xss", ver="unverified", **kw):
    ev = Evidence(source="s", rule_id="r", severity=sev, confidence=conf)
    return Finding(id=f"{file}:{line}:{sev}:{conf}:{ver}", severity=sev, confidence=conf, file=file, line=line,
                   category=cat, verification=ver, evidence=[ev], **kw)


def test_every_category_has_text():
    cats = {c for _, c in CATEGORY_RULES} | {"hardcoded-secret", "vulnerable-dependency"}
    assert cats <= KB.keys()
    assert all(i.strip() and r.strip() for i, r in KB.values())
    assert set(ALTERNATIVES) <= KB.keys()
    assert all(len(v) >= 2 and all(t.strip() for _, t in v) for v in ALTERNATIVES.values())


def test_ranking():
    fs = [_f("low"), _f("critical", "low"), _f("high", "low"), _f("high", "high", ver="confirmed"),
          _f("high", "high"), _f("high", "high", file="a.py", line=1), _f("high", "high", file="0.py", line=9)]
    got = [(f.severity.value, f.confidence.value, f.verification.value, f.file, f.line) for f in prioritise(fs)]
    assert got == [("critical", "low", "unverified", "a.py", 1),
                   ("high", "high", "confirmed", "a.py", 1),
                   ("high", "high", "unverified", "0.py", 9),
                   ("high", "high", "unverified", "a.py", 1),
                   ("high", "high", "unverified", "a.py", 1),
                   ("high", "low", "unverified", "a.py", 1),
                   ("low", "high", "unverified", "a.py", 1)]


def test_enrich_copies_and_keeps_scanner_text():
    a, b, c = _f(), _f(impact="scanner says"), _f(cat="")
    out = enrich([a, b, c])
    assert a.impact == "" and out[0].impact == KB["xss"][0] and out[0].remediation == KB["xss"][1]
    assert out[1].impact == "scanner says" and out[1].remediation == KB["xss"][1]
    assert out[2].impact == "" and out[2].remediation == ""
