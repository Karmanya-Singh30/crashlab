from crashlab.engines import Ctx
from crashlab.engines.repo_intel import analyse
from crashlab.graph import build_graph


def test_repo_intel(tmp_path):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\nfrom flask import Flask\napp = FastAPI()\nflask_app = Flask('x')\n\n"
        "@app.get('/users')\ndef list_users():\n    pass\n\n"
        "@flask_app.route('/login', methods=['POST'])\ndef login():\n    pass\n")
    (tmp_path / "urls.py").write_text("from django.urls import path\nurlpatterns = [path('items/', views.items)]\n")
    (tmp_path / "models.py").write_text(
        "from sqlalchemy import Column, Integer\nfrom pydantic import BaseModel\n"
        "class User(Base):\n    id = Column(Integer)\n    name = Column(Integer)\n"
        "class UserOut(BaseModel):\n    id: int\n")
    (tmp_path / "schema.sql").write_text("CREATE TABLE orders (id int);\n")
    (tmp_path / "server.js").write_text("router.post('/pay', handler);\n")
    (tmp_path / ".env").write_text("SECRET=hunter2\n")
    (tmp_path / "Dockerfile").write_text("FROM python\n")
    (tmp_path / "bad.py").write_text("def (:\n")
    res = analyse(Ctx(tmp_path, build_graph(tmp_path), []))
    titles = {i.title for i in res.items}
    assert {"Endpoint: GET /users", "Endpoint: POST /login", "Endpoint: ANY /items/", "Endpoint: POST /pay"} <= titles
    assert {"Model (SQLAlchemy): User", "Model (schema): UserOut", "Model (SQL table): orders"} <= titles
    assert {"Config: .env", "Config: Dockerfile"} <= titles
    user = next(i for i in res.items if i.title == "Model (SQLAlchemy): User")
    assert "id, name" in user.detail
    assert "hunter2" not in res.model_dump_json()
    m = res.metrics
    assert m["endpoints"] == 4 and m["models"] == 3 and m["config_files"] == 2 and m["unparsed_files"] == 1
    assert m["classes"] == 2 and "py:" in m["languages"]
