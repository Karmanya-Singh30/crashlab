import sqlite3

from fastapi.testclient import TestClient

from crashlab.api import app as appmod
from crashlab.core.store import SCHEMA_VERSION, connect

RID = "a" * 32


def test_schema_version_stamped(tmp_path):
    p = str(tmp_path / "a.db")
    connect(p).close()
    assert sqlite3.connect(p).execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_corrupt_stored_json_is_a_clear_500_not_a_crash(tmp_path):
    app = appmod.create_app(tmp_path)
    db = connect(str(tmp_path / "runs.sqlite"))
    db.execute("INSERT INTO runs VALUES (?,'x','t','{}')", (RID,))
    db.execute("INSERT INTO findings VALUES (?,0,'not json')", (RID,))
    db.commit()
    r = TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False).get(f"/runs/{RID}")
    assert r.status_code == 500 and "scan again" in r.json()["detail"]
