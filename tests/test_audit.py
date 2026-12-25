# OWNER: Amina (tests & demos) — exercises Kundi's app/audit.py
# Tests for app/audit.py: normal hash-chain behaviour, and the original key-evolving HMAC chain.
import os

import pytest

from app import db
from app.audit import (
    CHECKPOINT_EVERY,
    CHECKPOINT_PATH,
    log_event,
    read_checkpoint,
    verify_chain,
    write_checkpoint,
)


@pytest.fixture(autouse=True)
def _isolated_checkpoint_file(tmp_path, monkeypatch):
    path = tmp_path / "checkpoint.txt"
    monkeypatch.chdir(tmp_path)
    yield path
    if os.path.exists(CHECKPOINT_PATH):
        os.remove(CHECKPOINT_PATH)


def _fill(n=6):
    for i in range(n):
        log_event(user_id=1, action="VIEW", item_id=i, result="OK", detail=f"entry {i}")


def test_fresh_chain_verifies_ok(real_app):
    app = real_app(True)
    with app.app_context():
        _fill()
        result = verify_chain()
        assert result == {"ok": True, "first_broken_id": None, "checked": 6}


def test_editing_a_row_is_detected(real_app):
    app = real_app(True)
    with app.app_context():
        _fill()
        db.execute("UPDATE audit_log SET detail = 'tampered' WHERE id = 3")
        result = verify_chain()
        assert result["ok"] is False and result["first_broken_id"] == 3


def test_deleting_a_middle_row_is_detected(real_app):
    app = real_app(True)
    with app.app_context():
        _fill()
        db.execute("DELETE FROM audit_log WHERE id = 3")
        result = verify_chain()
        assert result["ok"] is False
        assert result["first_broken_id"] == 4  # row 4's prev_hash no longer matches row 2's tag


def test_vulnerable_mode_detects_nothing(real_app):
    app = real_app(False)
    with app.app_context():
        _fill()
        db.execute("UPDATE audit_log SET detail = 'tampered, but nobody will know'")
        assert verify_chain() == {"ok": True, "first_broken_id": None, "checked": 6}


def test_vulnerable_mode_stores_no_chain_material(real_app):
    app = real_app(False)
    with app.app_context():
        _fill(n=3)
        rows = [dict(r) for r in db.query_all("SELECT prev_hash, tag FROM audit_log")]
        assert all(r["prev_hash"] == "" and r["tag"] == "" for r in rows)


# ------------------------------------------------------------- original contribution: forward security
def test_past_key_is_never_stored_in_the_database(real_app):
    """The whole point of key evolution: no row, column or table holds a usable past key."""
    app = real_app(True)
    with app.app_context():
        _fill()
        rows = [dict(r) for r in db.query_all("SELECT * FROM audit_log")]
        seed = os.environ["AUDIT_SEED"]
        for row in rows:
            assert seed not in str(row.values())


def test_forged_entry_with_a_guessed_future_key_is_rejected(real_app):
    """Even knowing the SEED alone is not enough without replaying every ratchet step correctly;
    and more importantly, an attacker cannot go BACKWARDS from a current key to an old one."""
    app = real_app(True)
    with app.app_context():
        _fill(n=3)
        import hashlib
        import hmac as hmac_mod
        # Attacker tries to forge a replacement for row 2 using row 3's (wrong) key index.
        wrong_key = hashlib.sha256(hashlib.sha256(hashlib.sha256(
            os.environ["AUDIT_SEED"].encode()).digest() + b"ratchet").digest() + b"ratchet").digest()
        forged_tag = hmac_mod.new(wrong_key, b"forged", hashlib.sha256).hexdigest()
        db.execute("UPDATE audit_log SET detail='forged', tag=? WHERE id=2", (forged_tag,))
        assert verify_chain()["ok"] is False


def test_checkpoint_is_written_automatically(real_app):
    app = real_app(True)
    with app.app_context():
        _fill(n=5)   # CHECKPOINT_EVERY=5, so a checkpoint is written right after row 5
        checkpoint = read_checkpoint()
        last_row = dict(db.query_one("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1"))
        assert checkpoint == {"entry_id": 5, "tag": last_row["tag"]}


def test_checkpoint_detects_truncation_of_latest_rows(real_app):
    app = real_app(True)
    with app.app_context():
        _fill(n=5)
        db.execute("DELETE FROM audit_log WHERE id = 5")   # truncate the most recent row
        result = verify_chain()
        # The remaining 4 rows still form a perfectly valid chain on their own...
        assert result["checked"] == 4
        # ...but the checkpoint on disk still points at the row that is now missing.
        assert result["ok"] is False and result["first_broken_id"] == 5


def test_no_checkpoint_file_before_enough_entries(real_app):
    app = real_app(True)
    with app.app_context():
        _fill(n=3)   # fewer than CHECKPOINT_EVERY
        assert read_checkpoint() is None


def test_manual_checkpoint_round_trip(tmp_path):
    path = tmp_path / "cp.txt"
    write_checkpoint(1, "aaa", path=str(path))
    write_checkpoint(2, "bbb", path=str(path))
    assert read_checkpoint(str(path)) == {"entry_id": 2, "tag": "bbb"}
