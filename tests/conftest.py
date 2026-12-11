import os
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_tmp = tempfile.mkdtemp(prefix="sna-test-")
os.environ.setdefault("APP_DATA_DIR", _tmp)
os.environ.setdefault("APP_LOG", str(Path(_tmp) / "import.jsonl"))
os.environ.setdefault("BCRYPT_ROUNDS", "4")

from fastapi.testclient import TestClient  # noqa: E402

from server import security as sec  # noqa: E402
from server.app import create_app  # noqa: E402
from server.config import load_settings  # noqa: E402

PASSWORDS = {"alice": "Alice#Pass2025", "admin": "Admin#Pass2025"}


@pytest.fixture
def make_client(tmp_path):
    def _make(**overrides):
        s = replace(load_settings(), data_dir=tmp_path, db_path=tmp_path / "app.db",
                    log_path=tmp_path / "app.jsonl", bcrypt_rounds=4, **overrides)
        app = create_app(s)
        app.state.db.create_user("alice", sec.hash_password(PASSWORDS["alice"], 4), "user")
        app.state.db.create_user("admin", sec.hash_password(PASSWORDS["admin"], 4), "admin")
        return TestClient(app)
    return _make


@pytest.fixture
def client(make_client):
    return make_client()


def login(c, user, otp=None, password=None):
    return c.post("/auth/login", json={"username": user, "password": password or PASSWORDS[user], "otp": otp})


def auth(token):
    return {"Authorization": f"Bearer {token}"}
