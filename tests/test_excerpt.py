from crashlab.core.excerpt import REDACTED, attach_excerpts
from crashlab.findings import Confidence, Evidence, Finding, Severity

SECRET = "SECRETVALUE123"


def _f(file, line, category, source="semgrep", end=None):
    ev = Evidence(source=source, rule_id="r", severity=Severity.high, confidence=Confidence.high)
    return Finding(id=f"{file}:{line}", severity=Severity.high, confidence=Confidence.high, file=file,
                   line=line, end_line=end, category=category, evidence=[ev])


def test_excerpt_is_context_around_the_finding(tmp_path):
    (tmp_path / "a.py").write_text("\n".join(f"line{i}" for i in range(1, 21)) + "\n")
    out = attach_excerpts(tmp_path, [_f("a.py", 10, "sql-injection")])[0]
    assert out.excerpt.start == 5 and out.excerpt.focus_start == 10 and out.excerpt.focus_end == 10
    assert out.excerpt.lines == [f"line{i}" for i in range(5, 16)]  # 5 lines either side


def test_secret_lines_are_redacted_in_every_excerpt(tmp_path):
    (tmp_path / "cfg.py").write_text(f"a = 1\nb = 2\nKEY = '{SECRET}'\nc = 3\nd = eval(x)\n")
    findings = [_f("cfg.py", 3, "hardcoded-secret", source="gitleaks"), _f("cfg.py", 5, "code-injection")]
    out = attach_excerpts(tmp_path, findings)
    for f in out:
        assert SECRET not in "\n".join(f.excerpt.lines)
    assert out[0].excerpt.lines[2] == REDACTED
    assert out[1].excerpt.lines[-1] == "d = eval(x)"  # non-secret lines stay readable


def test_unreadable_file_gives_no_excerpt(tmp_path):
    out = attach_excerpts(tmp_path, [_f("missing.py", 1, "xss")])[0]
    assert out.excerpt is None
