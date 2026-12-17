# OWNER: Amina (Security + Testing layer)
# Tests: passwords, login, sessions, lockout, rate limiting, decorators, replay protection.
import secrets
import time

import pytest

import support_db
from app.auth import routes
from app.auth.passwords import hash_password, needs_rehash, verify_password
from app.security.replay import sign_request

PW = "Demo@12345"


def login(client, user="low_user", password=PW, **kw):
    return client.post("/login", json={"username": user, "password": password}, **kw)


def signed(key, method, path, body=b"", ts=None, nonce=None):
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or secrets.token_hex(8)
    return {"X-Timestamp": str(ts), "X-Nonce": nonce,
            "X-Signature": sign_request(key, method, path, ts, nonce, body)}


def actions(events):
    return [e["action"] for e in events]


# ------------------------------------------------------------------ passwords
def test_hash_formats_follow_mode(make_app):
    with make_app(True).app_context():
        assert hash_password("x").startswith("$argon2")
    with make_app(False).app_context():
        h = hash_password("x")
        assert len(h) == 32 and h == "9dd4e461268c8034f5c8564e155c67a6"   # unsalted md5 of "x"


def test_verify_understands_both_formats(make_app):
    with make_app(True).app_context():
        argon = hash_password("pw1")
    with make_app(False).app_context():
        md5 = hash_password("pw1")
    for stored in (argon, md5):
        assert verify_password("pw1", stored)
        assert not verify_password("wrong", stored)
    assert not verify_password("pw1", "garbage")
    assert not verify_password("pw1", "")
    assert not verify_password(None, argon)


def test_argon_hashes_are_salted(make_app):
    with make_app(True).app_context():
        assert hash_password("same") != hash_password("same")


def test_old_md5_hash_upgraded_after_secure_login(make_app, db_path):
    make_app(False)                      # seeds users with MD5
    secure_app = __import__("harness").create_test_app(True)   # same DB, secure mode
    c = secure_app.test_client()
    assert login(c).status_code == 200
    stored = support_db.get_user_by_username("low_user")["password_hash"]
    assert stored.startswith("$argon2")
    with secure_app.app_context():
        assert not needs_rehash(stored)


# ------------------------------------------------------------------ login basics
def test_login_success_json_contract(make_app, audit_events):
    c = make_app(True).test_client()
    r = login(c)
    body = r.get_json()
    assert r.status_code == 200 and body["ok"] is True
    assert len(body["request_key"]) == 64 and body["csrf_token"]
    assert body["user"] == {"id": 2, "username": "low_user", "role": "user"}
    assert "password" not in str(body).lower()
    assert "LOGIN_OK" in actions(audit_events)


def test_login_form_redirects_to_dashboard(make_app):
    c = make_app(True).test_client()
    r = c.post("/login", data={"username": "low_user", "password": PW})
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    assert b"dashboard of low_user" in c.get("/dashboard").data


def test_login_page_renders(make_app):
    r = make_app(True).test_client().get("/login")
    assert r.status_code == 200 and b"Sign in" in r.data


@pytest.mark.parametrize("secure", [True, False])
def test_wrong_password_and_unknown_user_look_identical(make_app, secure):
    c = make_app(secure).test_client()
    a = login(c, "low_user", "nope")
    b = login(c, "ghost_user", "nope")
    assert a.status_code == b.status_code == 401
    assert a.get_json()["error"] == b.get_json()["error"]


def test_missing_fields_rejected(make_app):
    c = make_app(True).test_client()
    assert c.post("/login", json={"username": "low_user"}).status_code == 400
    assert c.post("/login", json={"username": ["a"], "password": {"b": 1}}).status_code == 400
    assert c.post("/login", data={}).status_code == 400


def test_oversized_password_rejected_without_hashing_it(make_app):
    c = make_app(True).test_client()
    assert login(c, password="A" * 100000).status_code == 401


def test_html_error_is_escaped(make_app):
    c = make_app(True).test_client()
    r = c.post("/login", data={"username": "<script>alert(1)</script>", "password": "x"})
    assert b"<script>alert(1)</script>" not in r.data


# ------------------------------------------------------------------ sessions
def test_session_cookie_flags_secure_mode(make_app):
    r = login(make_app(True).test_client())
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_session_cookie_flags_vulnerable_mode(make_app):
    r = login(make_app(False).test_client())
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" not in cookie and "SameSite" not in cookie


def test_session_id_stored_only_as_hash(make_app, db_path):
    c = make_app(True).test_client()
    login(c)
    cookie_value = c.get_cookie("hv_session").value
    row = support_db.query_one("SELECT * FROM sessions")
    assert row["id"] != cookie_value and len(row["id"]) == 64


def test_every_login_gets_a_new_session_id(make_app):
    app = make_app(True)
    c1, c2 = app.test_client(), app.test_client()
    login(c1); login(c2)
    assert c1.get_cookie("hv_session").value != c2.get_cookie("hv_session").value


def test_expired_session_is_rejected_and_deleted(make_app, db_path):
    c = make_app(True).test_client()
    login(c)
    support_db.execute("UPDATE sessions SET expires_at = ?", (int(time.time()) - 1,))
    assert c.get("/dashboard").status_code == 302
    assert support_db.query_one("SELECT COUNT(*) AS n FROM sessions")["n"] == 0


def test_tampered_cookie_rejected(make_app):
    c = make_app(True).test_client()
    login(c)
    c.set_cookie("hv_session", "A" * 43)
    assert c.get("/dashboard").status_code == 302


def test_logout_destroys_session(make_app, audit_events, db_path):
    c = make_app(True).test_client()
    body = login(c).get_json()
    assert c.post("/logout", headers={"X-CSRF-Token": body["csrf_token"], "Accept": "application/json"}).status_code == 200
    assert c.get("/dashboard").status_code == 302
    assert support_db.query_one("SELECT COUNT(*) AS n FROM sessions")["n"] == 0
    assert "LOGOUT" in actions(audit_events)


def test_logout_requires_post(make_app):
    assert make_app(True).test_client().get("/logout").status_code == 405


# ------------------------------------------------------------------ decorators
def test_login_required_redirects_html_and_401_for_json(make_app):
    c = make_app(True).test_client()
    r = c.get("/dashboard")
    assert r.status_code == 302 and "/login?next=/dashboard" in r.headers["Location"]
    assert c.get("/dashboard", headers={"Accept": "application/json"}).status_code == 401
    assert c.get("/api/items/1").status_code == 401


def test_role_required(make_app):
    app = make_app(True)
    low, admin, anon = app.test_client(), app.test_client(), app.test_client()
    login(low); login(admin, "admin")
    assert low.get("/admin-only").status_code == 403
    assert admin.get("/admin-only").status_code == 200
    assert anon.get("/admin-only").status_code == 302


@pytest.mark.parametrize("target,expected_end", [
    ("/items/1", "/items/1"), ("//evil.com", "/dashboard"), ("http://evil.com", "/dashboard"),
    ("/\\evil.com", "/dashboard"), ("javascript:alert(1)", "/dashboard"),
])
def test_next_parameter_cannot_cause_open_redirect(make_app, target, expected_end):
    c = make_app(True).test_client()
    r = c.post("/login", data={"username": "low_user", "password": PW, "next": target})
    assert r.headers["Location"].endswith(expected_end)


def test_current_user_never_exposes_password_hash(make_app):
    app = make_app(True)
    c = app.test_client()
    login(c)
    from app.auth import current_user
    with app.test_request_context("/", headers={"Cookie": f"hv_session={c.get_cookie('hv_session').value}"}):
        user = current_user()
        assert set(user) == {"id", "username", "department_id", "clearance", "integrity", "role"}


# ------------------------------------------------------------------ lockout
def test_account_locks_after_five_failures(make_app, audit_events):
    c = make_app(True).test_client()
    for _ in range(5):
        assert login(c, password="bad").status_code == 401
    r = login(c, password=PW)                      # correct password, but locked
    assert r.status_code == 423 and "locked" in r.get_json()["error"].lower()
    assert "ACCOUNT_LOCKED" in actions(audit_events)
    assert actions(audit_events).count("LOGIN_FAIL") >= 5


def test_lockout_is_per_account(make_app):
    c = make_app(True).test_client()
    for _ in range(5):
        login(c, "low_user", "bad")
    assert login(c, "mid_user").status_code == 200


def test_lock_expires(make_app, db_path):
    c = make_app(True).test_client()
    for _ in range(5):
        login(c, password="bad")
    support_db.execute("UPDATE users SET locked_until = ? WHERE username='low_user'", (int(time.time()) - 1,))
    assert login(c).status_code == 200


def test_success_resets_failure_counter(make_app, db_path):
    c = make_app(True).test_client()
    for _ in range(4):
        login(c, password="bad")
    assert login(c).status_code == 200
    assert support_db.get_user_by_username("low_user")["failed_attempts"] == 0
    for _ in range(4):                             # 4 more failures must NOT lock (counter was reset)
        assert login(c, password="bad").status_code == 401


def test_no_lockout_in_vulnerable_mode(make_app):
    c = make_app(False).test_client()
    for _ in range(15):
        assert login(c, password="bad").status_code == 401
    assert login(c).status_code == 200


def test_secrets_never_written_to_audit_log(make_app, audit_events):
    c = make_app(True).test_client()
    login(c, password="Sup3r-Secret-Guess")
    login(c)
    assert "Sup3r-Secret-Guess" not in str(audit_events) and PW not in str(audit_events)


# ------------------------------------------------------------------ rate limiting
def test_login_rate_limit_secure(make_app, audit_events):
    c = make_app(True).test_client()
    codes = [login(c, f"ghost{i}", "x").status_code for i in range(routes.LOGIN_LIMIT + 3)]
    assert codes[:routes.LOGIN_LIMIT] == [401] * routes.LOGIN_LIMIT
    assert codes[routes.LOGIN_LIMIT:] == [429] * 3
    assert actions(audit_events).count("RATE_LIMITED") == 1       # logged once, not per request
    r = login(c, "ghost", "x")
    assert int(r.headers["Retry-After"]) >= 1


def test_no_rate_limit_in_vulnerable_mode(make_app):
    c = make_app(False).test_client()
    assert all(login(c, f"ghost{i}", "x").status_code == 401 for i in range(routes.LOGIN_LIMIT + 5))


# ------------------------------------------------------------------ replay protection
def _session(app):
    c = app.test_client()
    return c, login(c, "secret_user").get_json()["request_key"]


def test_valid_signed_request_accepted(make_app):
    c, key = _session(make_app(True))
    r = c.get("/api/items/2", headers=signed(key, "GET", "/api/items/2"))
    assert r.status_code == 200 and r.get_json()["id"] == 2


def test_replayed_request_rejected(make_app, audit_events):
    c, key = _session(make_app(True))
    headers = signed(key, "GET", "/api/items/2")
    assert c.get("/api/items/2", headers=headers).status_code == 200
    again = c.get("/api/items/2", headers=headers)               # exact copy = replay
    assert again.status_code == 401 and "replay" in again.get_json()["error"]
    assert any(e["action"] == "REPLAY_REJECTED" and e["item_id"] == 2 for e in audit_events)


def test_stale_timestamp_rejected(make_app):
    c, key = _session(make_app(True))
    old = signed(key, "GET", "/api/items/2", ts=int(time.time()) - 120)
    assert c.get("/api/items/2", headers=old).status_code == 401


def test_future_timestamp_rejected(make_app):
    c, key = _session(make_app(True))
    future = signed(key, "GET", "/api/items/2", ts=int(time.time()) + 120)
    assert c.get("/api/items/2", headers=future).status_code == 401


def test_bad_signature_rejected(make_app):
    c, key = _session(make_app(True))
    headers = signed("0" * 64, "GET", "/api/items/2")
    assert c.get("/api/items/2", headers=headers).status_code == 401


def test_signature_does_not_transfer_to_another_path_or_query(make_app):
    c, key = _session(make_app(True))
    headers = signed(key, "GET", "/api/items/2")
    assert c.get("/api/items/3", headers=headers).status_code == 401
    assert c.get("/api/items/2?extra=1", headers=signed(key, "GET", "/api/items/2")).status_code == 401
    assert c.get("/api/items/2?extra=1", headers=signed(key, "GET", "/api/items/2?extra=1")).status_code == 200


def test_body_is_covered_by_signature(make_app):
    c, key = _session(make_app(True))
    h = signed(key, "POST", "/api/echo", body=b"original")
    assert c.post("/api/echo", data=b"tampered", headers=h).status_code == 401
    h2 = signed(key, "POST", "/api/echo", body=b"original")
    assert c.post("/api/echo", data=b"original", headers=h2).status_code == 200


@pytest.mark.parametrize("missing", ["X-Timestamp", "X-Nonce", "X-Signature"])
def test_missing_headers_rejected(make_app, missing):
    c, key = _session(make_app(True))
    headers = signed(key, "GET", "/api/items/2")
    headers.pop(missing)
    assert c.get("/api/items/2", headers=headers).status_code == 401


@pytest.mark.parametrize("nonce", ["short", "ZZZZZZZZZZZZZZZZ", "a" * 65, "../../etc"])
def test_malformed_nonce_rejected(make_app, nonce):
    c, key = _session(make_app(True))
    assert c.get("/api/items/2", headers=signed(key, "GET", "/api/items/2", nonce=nonce)).status_code == 401


def test_other_sessions_key_does_not_work(make_app):
    app = make_app(True)
    attacker, attacker_key = app.test_client(), None
    attacker_key = login(attacker, "low_user").get_json()["request_key"]
    victim, victim_key = _session(app)
    # attacker signs with own key but sends victim-like request on victim's session: must fail
    assert victim.get("/api/items/2", headers=signed(attacker_key, "GET", "/api/items/2")).status_code == 401


def test_unauthenticated_api_call_rejected(make_app):
    assert make_app(True).test_client().get("/api/items/2").status_code == 401


def test_bad_signature_does_not_consume_nonce(make_app, db_path):
    c, key = _session(make_app(True))
    c.get("/api/items/2", headers=signed("1" * 64, "GET", "/api/items/2"))
    assert support_db.query_one("SELECT COUNT(*) AS n FROM nonces")["n"] == 0


def test_old_nonces_are_purged(make_app, db_path):
    c, key = _session(make_app(True))
    support_db.execute("INSERT INTO nonces(nonce, session_id, ts) VALUES ('deadbeefdeadbeef','x',?)", (int(time.time()) - 500,))
    c.get("/api/items/2", headers=signed(key, "GET", "/api/items/2"))
    assert support_db.query_one("SELECT COUNT(*) AS n FROM nonces WHERE nonce='deadbeefdeadbeef'")["n"] == 0


def test_replay_works_in_vulnerable_mode(make_app):
    c = make_app(False).test_client()
    login(c, "secret_user")
    for _ in range(3):                      # same request again and again: nothing stops it
        assert c.get("/api/items/2").status_code == 200
