# OWNER: Shared (added during the full-project review)
# End-to-end tests on the REAL app: real db.py, real routes, real crypto, real audit chain, real seed.
# The older tests in this folder use stand-ins (tests/harness.py, tests/support_db.py), which is why
# they could not see the integration bugs these tests guard against.
import hashlib
import json
import os
import secrets
import subprocess
import sys
import threading
import time

import pytest

from app import audit, create_app, db
from app.security import sign_request

PW = "Demo@12345"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def seeded(real_app):
    """seeded(secure) -> real app with demo/seed.py data. Item ids: 1 Office hours (class 0),
    2 Internal memo (1), 3 Threat assessment (2), 4 Master API key (3), 5 Declassification log (1, integrity 2).
    Users: 1 public_user, 2 internal_user, 3 conf_user, 4 secret_user, 5 admin, 6 officer."""
    def _make(secure):
        app = real_app(secure)
        with app.app_context():
            from demo.seed import seed
            seed()
        return app
    return _make


def login(app, username):
    client = app.test_client()
    data = client.post("/login", json={"username": username, "password": PW}).get_json()
    return client, data


def audit_actions(app, action=None):
    with app.app_context():
        sql, params = "SELECT * FROM audit_log", ()
        if action:
            sql, params = sql + " WHERE action = ?", (action,)
        return [dict(r) for r in db.query_all(sql, params)]


def signed_get(client, key, path, ts=None, nonce=None):
    ts = str(ts if ts is not None else int(time.time()))
    nonce = nonce or secrets.token_hex(8)
    return client.get(path, headers={"X-Timestamp": ts, "X-Nonce": nonce,
                                     "X-Signature": sign_request(key, "GET", path, ts, nonce)})


# ------------------------------------------------------------------ app skeleton
def test_fresh_checkout_creates_its_own_tables(tmp_path, monkeypatch):
    """`python run.py` on a new checkout must not 500 because nobody ran init_db."""
    monkeypatch.setenv("SECURE_MODE", "0")
    app = create_app(database=str(tmp_path / "brand_new.db"))
    assert app.test_client().post("/login", json={"username": "x", "password": "y"}).status_code == 401


@pytest.mark.parametrize("value,expected", [("1", True), ("true", True), ("TRUE", True), ("on", True),
                                            ("0", False), ("", False), ("false", False)])
def test_secure_mode_flag_parsing(tmp_path, monkeypatch, value, expected):
    monkeypatch.setenv("SECURE_MODE", value)
    monkeypatch.setenv("MASTER_KEY", "A" * 43 + "=")
    monkeypatch.setenv("AUDIT_SEED", "s")
    assert create_app(database=str(tmp_path / "f.db")).config["SECURE_MODE"] is expected


def test_secure_mode_without_secrets_fails_at_startup(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURE_MODE", "1")
    monkeypatch.delenv("MASTER_KEY", raising=False)
    monkeypatch.setenv("AUDIT_SEED", "s")
    with pytest.raises(RuntimeError, match="MASTER_KEY"):
        create_app(database=str(tmp_path / "x.db"))


def test_every_page_shows_the_logout_button(seeded):
    app = seeded(True)
    admin, _ = login(app, "admin")
    for path in ("/dashboard", "/admin", "/audit/verify"):
        assert b"/logout" in admin.get(path).data, path
    internal, _ = login(app, "internal_user")
    assert b"/logout" in internal.get("/items/2").data


# ------------------------------------------------------------------ the done criteria, on the real routes
def test_idor_blocked_and_logged_in_secure_mode(seeded):
    app = seeded(True)
    client, _ = login(app, "public_user")
    r = client.get("/items/4", headers={"Accept": "application/json"})
    assert r.status_code == 403
    assert [a["item_id"] for a in audit_actions(app, "VIEW_DENIED")] == [4]


def test_idor_works_in_vulnerable_mode(seeded):
    app = seeded(False)
    client, _ = login(app, "public_user")
    r = client.get("/items/4", headers={"Accept": "application/json"})
    assert r.status_code == 200 and "sk-live" in r.get_json()["content"]


@pytest.mark.parametrize("payload", ["admin' --", "' OR '1'='1' --", "x' OR 1=1 --"])
def test_sqli_login_bypass_only_in_vulnerable_mode(seeded, payload):
    bad = {"username": payload, "password": "wrong"}
    assert seeded(False).test_client().post("/login", json=bad).status_code == 200
    app = seeded(True)
    assert app.test_client().post("/login", json=bad).status_code == 401
    assert audit_actions(app, "LOGIN_FAIL")


def test_lockout_after_five_failures_logged(seeded):
    app = seeded(True)
    client = app.test_client()
    codes = [client.post("/login", json={"username": "public_user", "password": f"bad{i}"}).status_code
             for i in range(5)]
    assert codes == [401] * 5
    assert client.post("/login", json={"username": "public_user", "password": PW}).status_code == 423
    assert audit_actions(app, "ACCOUNT_LOCKED")


def test_replay_works_in_vulnerable_mode_rejected_in_secure_mode(seeded):
    vuln = seeded(False)
    client, data = login(vuln, "secret_user")
    ts, nonce = str(int(time.time())), secrets.token_hex(8)
    assert [signed_get(client, data["request_key"], "/api/items/4", ts, nonce).status_code
            for _ in range(3)] == [200, 200, 200]

    app = seeded(True)
    client, data = login(app, "secret_user")
    codes = [signed_get(client, data["request_key"], "/api/items/4", ts, nonce).status_code for _ in range(3)]
    assert codes == [200, 401, 401]
    old = str(int(time.time()) - 120)
    assert signed_get(client, data["request_key"], "/api/items/4", ts=old).status_code == 401   # stale timestamp
    rejected = audit_actions(app, "REPLAY_REJECTED")
    assert any("nonce already used" in a["detail"] for a in rejected)


def test_non_ascii_digit_timestamp_is_a_clean_401(seeded):
    app = seeded(True)
    client, data = login(app, "secret_user")
    assert signed_get(client, data["request_key"], "/api/items/4", ts="²").status_code == 401


# ------------------------------------------------------------------ vault routes
def test_declassify_keeps_the_item_readable(seeded):
    """Classification is part of the AES-GCM associated data, so declassify must re-seal the item."""
    app = seeded(True)
    officer, data = login(app, "officer")
    r = officer.post("/items/4/declassify", json={"classification": 2}, headers={"X-CSRF-Token": data["csrf_token"]})
    assert r.status_code == 200
    view = officer.get("/items/4", headers={"Accept": "application/json"})
    assert view.status_code == 200 and "sk-live" in view.get_json()["content"]
    with app.app_context():
        assert db.get_item(4)["classification"] == 2


def test_declassify_cannot_raise_classification(seeded):
    app = seeded(True)
    officer, data = login(app, "officer")
    r = officer.post("/items/4/declassify", json={"classification": 3}, headers={"X-CSRF-Token": data["csrf_token"]})
    assert r.status_code == 403            # item 4 is already classification 3: must go DOWN
    assert [a["result"] for a in audit_actions(app, "DECLASSIFY")] == ["DENIED"]


def test_api_view_respects_view_cap(seeded):
    app = seeded(True)
    with app.app_context():
        db.execute("UPDATE items SET view_cap = 1, views = 0 WHERE id = 1")
    client, data = login(app, "public_user")
    codes = [signed_get(client, data["request_key"], "/api/items/1").status_code for _ in range(3)]
    assert codes == [200, 403, 403]


def test_json_edit_stores_the_content(seeded):
    app = seeded(True)
    client, data = login(app, "internal_user")
    r = client.post("/items/2/edit", json={"content": "new text"}, headers={"X-CSRF-Token": data["csrf_token"]})
    assert r.status_code == 200
    assert client.get("/items/2", headers={"Accept": "application/json"}).get_json()["content"] == "new text"


def test_denied_create_uses_the_documented_action_name(seeded):
    app = seeded(True)
    client, data = login(app, "public_user")
    r = client.post("/items/new", json={"title": "t", "classification": 3, "content": "x"},
                    headers={"X-CSRF-Token": data["csrf_token"]})
    assert r.status_code == 403
    assert audit_actions(app, "CREATE_DENIED") == []
    assert [a["result"] for a in audit_actions(app, "CREATE")] == ["DENIED"]


def test_audit_log_does_not_leak_secret_item_titles(seeded):
    """A3: audit rows must not expose item titles above the viewer's clearance."""
    app = seeded(True)
    secret, data = login(app, "secret_user")
    title = "Project Nightfall"
    r = secret.post("/items/new", json={"title": title, "classification": 3, "content": "classified"},
                    headers={"X-CSRF-Token": data["csrf_token"]})
    assert r.status_code == 200
    created = [a for a in audit_actions(app, "CREATE") if a["result"] == "OK"]
    assert created and all(title not in a["detail"] for a in created)
    # Simulate a legacy CREATE row written before titles were removed from audit detail.
    legacy_detail = "legacy title: " + title
    with app.app_context():
        secret_id = db.get_user_by_username("secret_user")["id"]
        audit.log_event(secret_id, "CREATE", r.get_json()["id"], "OK", legacy_detail)
        assert db.query_one("SELECT id FROM audit_log WHERE detail = ?", (legacy_detail,))
    admin, _ = login(app, "admin")
    page = admin.get("/audit/")
    assert page.status_code == 200 and title.encode() not in page.data
    with app.app_context():
        assert audit.verify_chain()["ok"] is True


@pytest.mark.parametrize("body", [{"title": "t", "classification": "abc"}, {"title": "t", "classification": -1},
                                  {"title": "t", "type": "weird"}])
def test_create_rejects_bad_input_cleanly(seeded, body):
    app = seeded(True)
    client, data = login(app, "internal_user")
    assert client.post("/items/new", json=body, headers={"X-CSRF-Token": data["csrf_token"]}).status_code == 400


# ------------------------------------------------------------------ admin rules (A01 / privilege escalation)
@pytest.fixture
def admin_client(seeded):
    app = seeded(True)
    client, data = login(app, "admin")
    return app, client, {"X-CSRF-Token": data["csrf_token"]}


def test_admin_cannot_change_own_department_or_clearance(admin_client):
    app, client, h = admin_client
    me = 5
    assert client.post(f"/admin/users/{me}/department", json={"department_id": 2}, headers=h).status_code == 403
    assert client.post(f"/admin/users/{me}/clearance", json={"clearance": 0}, headers=h).status_code == 403
    assert [a["result"] for a in audit_actions(app, "ADMIN_CHANGE_DEPT")] == ["DENIED"]


def test_admin_cannot_modify_a_higher_cleared_account(admin_client):
    _, client, h = admin_client
    assert client.post("/admin/users/6/clearance", json={"clearance": 0}, headers=h).status_code == 403   # officer
    assert client.post("/admin/users/4/department", json={"department_id": 1}, headers=h).status_code == 403


def test_admin_promotion_cap_and_range(admin_client):
    _, client, h = admin_client
    assert client.post("/admin/users/1/clearance", json={"clearance": 3}, headers=h).status_code == 403
    assert client.post("/admin/users/1/clearance", json={"clearance": 1}, headers=h).status_code == 200
    assert client.post("/admin/users/1/clearance", json={"clearance": -1}, headers=h).status_code == 400
    assert client.post("/admin/users/1/clearance", json={"clearance": "x"}, headers=h).status_code == 400
    assert client.post("/admin/users/999/clearance", json={"clearance": 0}, headers=h).status_code == 404


def _new_user(**over):
    body = {"username": "newbie", "password": "longenough1", "department_id": 1, "clearance": 0,
            "integrity": 0, "role": "user"}
    body.update(over)
    return body


@pytest.mark.parametrize("over,status", [
    ({}, 200),
    ({"role": "superuser"}, 400),
    ({"role": "officer"}, 403),
    ({"clearance": 2}, 403),
    ({"integrity": 2}, 403),
    ({"clearance": -5}, 400),
    ({"clearance": "abc"}, 400),
    ({"department_id": 999}, 400),
    ({"username": "bad name"}, 400),
    ({"password": "short"}, 400),
])
def test_admin_create_user_validation(admin_client, over, status):
    _, client, h = admin_client
    assert client.post("/admin/users", json=_new_user(**over), headers=h).status_code == status


def test_admin_create_user_duplicate_is_409(admin_client):
    _, client, h = admin_client
    assert client.post("/admin/users", json=_new_user(), headers=h).status_code == 200
    assert client.post("/admin/users", json=_new_user(), headers=h).status_code == 409


def test_created_user_can_actually_log_in(admin_client):
    app, client, h = admin_client
    client.post("/admin/users", json=_new_user(), headers=h)
    r = app.test_client().post("/login", json={"username": "newbie", "password": "longenough1"})
    assert r.status_code == 200


# ------------------------------------------------------------------ audit chain (original contribution)
@pytest.fixture
def secure_log(real_app):
    app = real_app(True)
    ctx = app.app_context()
    ctx.push()
    yield app
    ctx.pop()


def _fill(n):
    for i in range(n):
        audit.log_event(1, "VIEW", i, "OK", f"e{i}")


def test_state_file_never_holds_a_past_key(secure_log):
    _fill(4)
    with open(audit._state_path()) as f:
        stored = json.load(f)
    key = hashlib.sha256(os.environ["AUDIT_SEED"].encode()).digest()
    past = []
    for _ in range(stored["index"]):
        past.append(key.hex())
        key = audit._ratchet(key)
    assert stored["index"] == 4 and stored["key"] == key.hex()
    assert stored["key"] not in past
    raw = open(audit._state_path()).read()
    assert not any(p in raw for p in past)


def test_verify_with_an_explicit_auditor_seed(secure_log):
    _fill(3)
    assert audit.verify_chain(seed=os.environ["AUDIT_SEED"])["ok"] is True
    assert audit.verify_chain(seed="not-the-seed")["ok"] is False


def test_chain_survives_concurrent_writers(secure_log):
    app = secure_log

    def worker():
        with app.app_context():
            _fill(10)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert audit.verify_chain() == {"ok": True, "first_broken_id": None, "checked": 60}


def test_wiping_the_whole_log_is_detected(secure_log):
    _fill(5)                                     # checkpoint written at 5
    db.execute("DELETE FROM audit_log")
    assert audit.verify_chain()["ok"] is False


def test_truncation_before_the_first_checkpoint_is_detected_via_state_file(secure_log):
    _fill(3)                                     # no checkpoint yet (CHECKPOINT_EVERY = 5)
    db.execute("DELETE FROM audit_log WHERE id = 3")
    result = audit.verify_chain()
    assert result["ok"] is False and result["first_broken_id"] == 3


def test_new_database_is_not_flagged_by_another_databases_checkpoint(real_app):
    first = real_app(True)
    with first.app_context():
        _fill(10)                                # leaves a checkpoint for 10 entries
    second = real_app(True)
    with second.app_context():
        _fill(3)
        assert audit.verify_chain() == {"ok": True, "first_broken_id": None, "checked": 3}


def test_chain_continues_after_the_state_file_is_lost(secure_log):
    _fill(3)
    os.remove(audit._state_path())               # rebuilt from the seed
    _fill(2)
    assert audit.verify_chain()["ok"] is True


def test_corrupt_checkpoint_line_does_not_crash_verify(secure_log):
    _fill(2)
    with open(audit._checkpoint_path(), "a") as f:
        f.write("garbage\n")
    assert audit.verify_chain()["ok"] is True


# ------------------------------------------------------------------ the demo scripts themselves
@pytest.mark.parametrize("script", ["01_idor", "02_plaintext_db", "03_sqli", "04_bruteforce",
                                    "05_audit_tamper", "06_biba_write_up", "07_replay"])
def test_demo_script_runs_in_both_modes(script):
    env = dict(os.environ, PYTHONPATH=ROOT)
    out = subprocess.run([sys.executable, os.path.join(ROOT, "demo", f"{script}.py")], capture_output=True,
                         text=True, cwd=ROOT, env=env, timeout=120)
    assert out.returncode == 0, out.stderr[-800:]
    assert out.stdout.count("Result:") == 2
    assert "SECURE_MODE=0" in out.stdout and "SECURE_MODE=1" in out.stdout
