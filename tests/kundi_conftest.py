# OWNER: Kundi (Database layer)
# Shared fixtures for Kundi's own tests (test_crypto.py, test_audit.py). Independent of Amina's
# stand-ins in conftest.py / harness.py - these use the REAL app, REAL db.py, REAL crypto and audit chain.
import base64
import os

import pytest

from app import create_app, db


def _random_master_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


@pytest.fixture
def real_app(tmp_path, monkeypatch):
    def _make(secure: bool, master_key=None, audit_seed="test-seed"):
        db_file = tmp_path / f"real_{os.urandom(4).hex()}.db"
        monkeypatch.setenv("SECURE_MODE", "1" if secure else "0")
        monkeypatch.setenv("MASTER_KEY", master_key if master_key is not None else _random_master_key())
        monkeypatch.setenv("AUDIT_SEED", audit_seed)
        monkeypatch.setenv("DATABASE", str(db_file))
        app = create_app(database=str(db_file))
        with app.app_context():
            db.init_db()
        return app
    return _make
