from crashlab.scanners import setup


def test_ensure_runs_missing_fetchers_and_records_failure(tmp_path, monkeypatch):
    calls = []

    class M:
        def __init__(self, n):
            self.n = n

        def main(self):
            calls.append(self.n)

    monkeypatch.setattr(setup, "BIN", tmp_path / "bin")
    monkeypatch.setattr(setup, "DEFAULT_SEMGREP_RULES", tmp_path / "rules")
    monkeypatch.setattr(setup, "_load", lambda n: M(n))
    setup.ensure()
    assert calls == ["fetch_tools", "fetch_rules"] and setup.STATUS["state"] == "done"

    def boom(n):
        raise SystemExit("checksum mismatch")

    monkeypatch.setattr(setup, "_load", boom)
    setup.ensure()
    assert setup.STATUS["state"] == "failed" and "checksum" in setup.STATUS["error"]
