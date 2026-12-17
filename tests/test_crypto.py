# OWNER: Kundi (Database layer)
# Tests for app/vault/crypto.py and app/vault/service.py.
import pytest

from app import db
from app.vault import service
from app.vault.crypto import DecryptionError, decrypt_item, encrypt_item


def test_round_trip_secure_mode(real_app):
    app = real_app(True)
    with app.app_context():
        item_id = service.save_item(
            {"title": "t", "type": "document", "department_id": 1, "classification": 2,
             "integrity": 1, "owner_id": 1}, b"hello world")
        assert service.load_item_plaintext(item_id) == b"hello world"


def test_ciphertext_is_not_plaintext_in_secure_mode(real_app):
    app = real_app(True)
    with app.app_context():
        item_id = service.save_item(
            {"title": "t", "type": "secret", "department_id": 1, "classification": 3,
             "integrity": 1, "owner_id": 1}, b"TOP-SECRET-VALUE")
        row = db.get_item_row(item_id)
        assert b"TOP-SECRET-VALUE" not in row["ciphertext"]
        assert row["wrapped_key"] and row["nonce"] and row["wrap_nonce"]


def test_plaintext_stored_directly_in_vulnerable_mode(real_app):
    app = real_app(False)
    with app.app_context():
        item_id = service.save_item(
            {"title": "t", "type": "secret", "department_id": 1, "classification": 3,
             "integrity": 1, "owner_id": 1}, b"TOP-SECRET-VALUE")
        row = db.get_item_row(item_id)
        assert row["ciphertext"] == b"TOP-SECRET-VALUE"
        assert row["wrapped_key"] == b""


def test_tampered_ciphertext_fails_to_decrypt(real_app):
    app = real_app(True)
    with app.app_context():
        item_id = service.save_item(
            {"title": "t", "type": "document", "department_id": 1, "classification": 1,
             "integrity": 1, "owner_id": 1}, b"original content")
        row = db.get_item_row(item_id)
        tampered = row["ciphertext"][:-1] + bytes([row["ciphertext"][-1] ^ 0xFF])
        db.execute("UPDATE items SET ciphertext = ? WHERE id = ?", (tampered, item_id))
        with pytest.raises(DecryptionError):
            service.load_item_plaintext(item_id)


def test_swapping_another_items_ciphertext_fails(real_app):
    """AAD binds item_id: item B's ciphertext cannot be pasted into item A's row."""
    app = real_app(True)
    with app.app_context():
        a = service.save_item({"title": "a", "type": "document", "department_id": 1,
                               "classification": 1, "integrity": 1, "owner_id": 1}, b"content A")
        b = service.save_item({"title": "b", "type": "document", "department_id": 1,
                               "classification": 1, "integrity": 1, "owner_id": 1}, b"content B")
        row_b = db.get_item_row(b)
        db.execute("UPDATE items SET ciphertext=?, nonce=?, wrapped_key=?, wrap_nonce=? WHERE id=?",
                   (row_b["ciphertext"], row_b["nonce"], row_b["wrapped_key"], row_b["wrap_nonce"], a))
        with pytest.raises(DecryptionError):
            service.load_item_plaintext(a)


def test_editing_classification_column_directly_breaks_decryption(real_app):
    """AAD binds classification too: editing clearance level in the DB alone must not silently work."""
    app = real_app(True)
    with app.app_context():
        item_id = service.save_item(
            {"title": "t", "type": "document", "department_id": 1, "classification": 1,
             "integrity": 1, "owner_id": 1}, b"secret-ish content")
        db.execute("UPDATE items SET classification = 3 WHERE id = ?", (item_id,))
        with pytest.raises(DecryptionError):
            service.load_item_plaintext(item_id)


def test_wrong_master_key_cannot_decrypt(real_app, monkeypatch):
    app = real_app(True)
    with app.app_context():
        item_id = service.save_item(
            {"title": "t", "type": "secret", "department_id": 1, "classification": 3,
             "integrity": 2, "owner_id": 1}, b"content")
    import base64
    monkeypatch.setenv("MASTER_KEY", base64.b64encode(b"0" * 32).decode())
    from app import create_app
    app2 = create_app(database=app.config["DATABASE"])
    with app2.app_context():
        with pytest.raises(DecryptionError):
            service.load_item_plaintext(item_id)


def test_update_item_content_reencrypts(real_app):
    app = real_app(True)
    with app.app_context():
        item_id = service.save_item(
            {"title": "t", "type": "document", "department_id": 1, "classification": 1,
             "integrity": 1, "owner_id": 1}, b"version 1")
        service.update_item_content(item_id, b"version 2")
        assert service.load_item_plaintext(item_id) == b"version 2"


def test_missing_master_key_raises_clear_error(real_app, monkeypatch):
    app = real_app(True)
    with app.app_context():
        monkeypatch.delenv("MASTER_KEY", raising=False)
        from flask import current_app
        current_app.config["MASTER_KEY"] = None
        with pytest.raises(RuntimeError, match="MASTER_KEY"):
            encrypt_item(b"x", 1, 1)


def test_load_item_plaintext_unknown_id_raises(real_app):
    app = real_app(True)
    with app.app_context():
        with pytest.raises(LookupError):
            service.load_item_plaintext(999999)


def test_decrypt_item_direct_round_trip(real_app):
    app = real_app(True)
    with app.app_context():
        sealed = encrypt_item(b"direct call", 42, 2)
        row = {**sealed, "id": 42, "classification": 2}
        assert decrypt_item(row) == b"direct call"
