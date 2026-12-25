"""Regression tests against disposable SQLite databases and the real Flask routes."""
import pytest

from app import access, create_app, db
from app import audit as audit_log
from app import auth, crypto
from tests.test_integration import login, seeded, signed_get


def test_secure_defaults(tmp_path, monkeypatch):
    monkeypatch.delenv("SECURE_MODE", raising=False)
    monkeypatch.setenv("MASTER_KEY", "A" * 43 + "=")
    monkeypatch.setenv("AUDIT_SEED", "fixture")
    app = create_app(str(tmp_path / "test.db"))
    assert app.config["SECURE_MODE"] and app.secret_key != "dev"
    monkeypatch.setenv("SECURE_MODE", "typo")
    with pytest.raises(RuntimeError, match="SECURE_MODE"):
        create_app(str(tmp_path / "test.db"))


def test_bad_key_rejected_before_writes(real_app):
    with pytest.raises(RuntimeError, match="MASTER_KEY"):
        real_app(True, master_key="invalid!")


def test_failed_encryption_rolls_back(seeded, monkeypatch):
    app = seeded(True)
    with app.app_context():
        before = db.list_items()
        monkeypatch.setitem(app.config, "MASTER_KEY", "short")
        with pytest.raises(RuntimeError):
            crypto.save_item(before[0], b"sample")
        assert db.list_items() == before


def test_activity_respects_access(seeded):
    client, _ = login(seeded(True), "public_user")
    assert client.get("/items/4").status_code == 403
    page = client.get("/dashboard").data
    for private in (b"Master API key", b"no read-up", b'href="/audit/"', b'/items/1/edit'):
        assert private not in page


def test_public_cannot_overwrite_notice(seeded):
    client, data = login(seeded(True), "public_user")
    assert client.post("/items/1/edit", json={"content": "replacement"},
                       headers={"X-CSRF-Token": data["csrf_token"]}).status_code == 403


def test_downloads_share_budget_with_views(seeded):
    app = seeded(True)
    client, data = login(app, "public_user")
    with app.app_context():
        db.execute("UPDATE items SET view_cap=2 WHERE id=1")
    assert client.get("/items/1/download").status_code == 200
    assert signed_get(client, data["request_key"], "/api/items/1/download").status_code == 200
    assert client.get("/items/1").status_code == 403


def test_failed_read_preserves_budget(seeded):
    app = seeded(True)
    client, _ = login(app, "public_user")
    with app.app_context():
        db.execute("UPDATE items SET nonce=NULL, view_cap=1 WHERE id=1")
    response = client.get("/items/1", headers={"Accept": "application/json"})
    assert response.status_code == 500 and "integrity" in response.json["error"]
    with app.app_context():
        assert db.get_item(1)["views"] == 0
        assert db.query_one("SELECT result FROM audit_log WHERE action='VIEW'")[0] == "FAIL"


def test_malformed_tokens_are_rejected(seeded):
    client, _ = login(seeded(True), "internal_user")
    assert client.post("/logout", data={"csrf_token": "é"}).status_code == 403
    headers = {"X-Signature": "é", "X-Nonce": "a"*32, "X-Timestamp": "1"}
    assert client.get("/api/items/2", headers=headers).status_code == 401


def test_invalid_bodies_do_not_mutate_data(seeded):
    app = seeded(True)
    client, data = login(app, "internal_user")
    headers = {"X-CSRF-Token": data["csrf_token"]}
    assert client.post("/items/2/edit", json={}, headers=headers).status_code == 400
    assert client.post("/items/new", json={"view_cap": 1.5}, headers=headers).status_code == 400
    admin, data = login(app, "admin")
    headers = {"X-CSRF-Token": data["csrf_token"]}
    assert admin.post("/admin/users/2/clearance", json={}, headers=headers).status_code == 400
    with app.app_context():
        assert db.get_user(2)["clearance"] == 1
        assert crypto.load_item_plaintext(2).startswith(b"Q3")


def test_cross_site_login_and_invalid_return_path(seeded):
    client = seeded(True).test_client()
    assert client.post("/login", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.get("/login", query_string={"next": "http://["}).status_code == 200


def test_audit_seed_belongs_to_app(real_app):
    app = real_app(True, audit_seed="first")
    real_app(True, audit_seed="second")
    with app.app_context():
        audit_log.log_event(None, "LOGIN_FAIL")
        assert audit_log.verify_chain("first")["ok"]


def test_feedback_and_demo_labels(seeded):
    client, data = login(seeded(True), "internal_user")
    page = client.post("/items/2/edit", data={"csrf_token": data["csrf_token"], "content": "New"},
                       follow_redirects=True).data
    assert b'role="status"' in page and b"Item updated" in page
    demo, _ = login(seeded(False), "admin")
    assert b"Chain intact" not in demo.get("/audit/verify").data


def test_lock_applied_during_password_check_wins(seeded, monkeypatch):
    app = seeded(True)
    verify = auth.verify_password

    def concurrent_lock(password, stored):
        # Simulate a parallel request reaching the lock threshold while
        # this request is busy hashing. The old snapshot must not win.
        db.execute("UPDATE users SET locked_until=4102444800 WHERE id=2")
        return verify(password, stored)

    monkeypatch.setattr(auth, "verify_password", concurrent_lock)
    client, response = login(app, "internal_user")
    assert "request_key" not in response
    assert client.get("/dashboard").status_code == 302


def test_stale_edit_cannot_write_down(seeded):
    app = seeded(True)
    with app.app_context():
        snapshot = db.get_item(2)
        crypto.declassify_item(2, 0)
        with pytest.raises(crypto.ItemChanged):
            crypto.update_item_content(2, b"replacement", expected=snapshot)
        assert crypto.load_item_plaintext(2).startswith(b"Q3")


def test_concurrent_last_view(seeded):
    from concurrent.futures import ThreadPoolExecutor
    app = seeded(True)
    clients = [login(app, "internal_user")[0] for _ in range(2)]
    with app.app_context():
        db.execute("UPDATE items SET view_cap=1 WHERE id=2")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda c: c.get("/items/2/download").status_code, clients))
    assert sorted(results) == [200, 403]


def test_malformed_session_expiry_fails_closed(seeded):
    app = seeded(True)
    client, _ = login(app, "public_user")
    with app.app_context():
        db.execute("UPDATE sessions SET expires_at=NULL")
    assert client.get("/dashboard").status_code == 302


def test_download_is_not_cacheable(seeded):
    client, _ = login(seeded(True), "internal_user")
    response = client.get("/items/2/download")
    assert response.data.startswith(b"Q3")
    assert response.cache_control.no_store


def test_unrepresentable_ids_and_text_are_client_errors(seeded):
    client, data = login(seeded(True), "internal_user")
    assert client.get("/items/9999999999999999999999").status_code == 404
    response = client.post("/items/2/edit", json={"content": "\ud800"},
                           headers={"X-CSRF-Token": data["csrf_token"]})
    assert response.status_code == 400


def test_seed_accounts_get_independent_salts(seeded):
    app = seeded(True)
    with app.app_context():
        assert db.get_user(1)["password_hash"] != db.get_user(2)["password_hash"]
