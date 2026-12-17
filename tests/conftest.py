# OWNER: Amina (Security + Testing layer). Kundi's real_app fixture lives in kundi_conftest.py.
# Keep Argon2 cheap in tests (production defaults stay untouched); set BEFORE anything imports
# app.auth.passwords. Without this the suite takes ~7 minutes instead of a few seconds.
import os
os.environ.setdefault("ARGON2_TIME_COST", "1")
os.environ.setdefault("ARGON2_MEMORY_COST", "8192")
os.environ.setdefault("ARGON2_PARALLELISM", "1")

import pytest

pytest_plugins = ["kundi_conftest"]

import harness
import support_db
from app import db
from app.auth.ratelimit import limiter
from app.security import events as events_module


@pytest.fixture(autouse=True)
def _fresh_limiter():
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    """Fresh SQLite file; Amina's code is pointed at the stand-in db functions."""
    path = tmp_path / "test.db"
    support_db.init(path)
    for name in support_db.NAMES:
        monkeypatch.setattr(db, name, getattr(support_db, name), raising=False)
    return path


@pytest.fixture
def audit_events(monkeypatch):
    """Captures every security event sent to the audit log."""
    captured = []

    def fake_log(user_id, action, item_id=None, result="OK", detail=""):
        captured.append(dict(user_id=user_id, action=action, item_id=item_id, result=result, detail=detail))

    monkeypatch.setattr(events_module, "log", fake_log)
    return captured


@pytest.fixture
def make_app(db_path, audit_events):
    def _make(secure: bool):
        flask_app = harness.create_test_app(secure)
        if support_db.query_one("SELECT COUNT(*) AS n FROM departments")["n"] == 0:
            harness.seed(flask_app)          # seed once per database, in the first app's mode
        return flask_app
    return _make
