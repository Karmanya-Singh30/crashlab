from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"


def test_nav_links_and_served_file():
    html = (WEB / "index.html").read_text("utf-8")
    for page in ("roadmap", "compare", "sandbox"):
        assert f'href="#/{page}"' in html
    assert '"/reports.js"' in (WEB / "server.mjs").read_text("utf-8")  # allow-list, or the app 404s


def test_no_innerhtml_in_reports():
    assert "innerHTML" not in (WEB / "reports.js").read_text("utf-8")
