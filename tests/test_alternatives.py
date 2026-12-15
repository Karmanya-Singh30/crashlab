from crashlab.advice.engine import ALTERNATIVES, KB, enrich
from crashlab.findings import Confidence, Evidence, Finding, Severity


def _f(category):
    ev = Evidence(source="bandit", rule_id="r", severity=Severity.high, confidence=Confidence.high)
    return Finding(id=category, severity=Severity.high, confidence=Confidence.high, file="a.py", line=1,
                   category=category, evidence=[ev])


def test_alternatives_only_reference_known_categories():
    assert set(ALTERNATIVES) <= set(KB)


def test_enrich_fills_alternatives_with_trade_offs():
    out = enrich([_f("command-injection"), _f("xss")])
    assert [a.option for a in out[0].alternatives] == [o for o, _ in ALTERNATIVES["command-injection"]]
    assert all(a.tradeoff for a in out[0].alternatives)
    assert out[1].alternatives == []  # no alternatives recorded for xss: shown as absent, not invented


def test_scanner_supplied_alternatives_are_kept():
    from crashlab.findings import Alternative
    f = _f("command-injection").model_copy(update={"alternatives": [Alternative(option="mine", tradeoff="t")]})
    assert [a.option for a in enrich([f])[0].alternatives] == ["mine"]
