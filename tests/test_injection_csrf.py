# OWNER: Amina (Security + Testing layer)
# Tests: SQL injection (login) and CSRF, in both modes.
import pytest

import support_db
from app.security.replay import sign_request

PW = "Demo@12345"
SQLI_USERNAMES = ["admin' --", "' OR '1'='1' --", "low_user' --", "x' OR 1=1 --"]


def login(client, user, password=PW):
    return client.post("/login", json={"username": user, "password": password})


# ------------------------------------------------------------------ SQL injection
@pytest.mark.parametrize("payload", SQLI_USERNAMES)
def test_sqli_bypasses_login_in_vulnerable_mode(make_app, payload):
    c = make_app(False).test_client()
    r = login(c, payload, "not-the-password")
    assert r.status_code == 200 and r.get_json()["ok"] is True      # logged in without a password
    assert c.get("/dashboard").status_code == 200


def test_sqli_logs_in_as_first_user_for_or_payload(make_app):
    c = make_app(False).test_client()
    assert login(c, "' OR '1'='1' --", "x").get_json()["user"]["username"] == "admin"


def test_vulnerable_mode_leaks_database_errors(make_app):
    r = login(make_app(False).test_client(), "'", "x")
    assert r.status_code == 500 and "Database error" in r.get_json()["error"]


def test_normal_login_still_works_in_vulnerable_mode(make_app):
    assert login(make_app(False).test_client(), "low_user").status_code == 200


@pytest.mark.parametrize("payload", SQLI_USERNAMES + ["'", "a;DROP TABLE users;--", "admin\x00"])
def test_sqli_blocked_in_secure_mode(make_app, payload):
    c = make_app(True).test_client()
    r = login(c, payload, "x")
    assert r.status_code == 401
    assert c.get("/dashboard").status_code == 302                    # no session was created


def test_sqli_in_password_field_blocked_in_secure_mode(make_app):
    c = make_app(True).test_client()
    assert login(c, "low_user", "' OR '1'='1").status_code == 401


def test_users_table_survives_injection_attempts(make_app, db_path):
    c = make_app(True).test_client()
    login(c, "x'; DROP TABLE users; --", "x")
    assert support_db.query_one("SELECT COUNT(*) AS n FROM users")["n"] == 5


# ------------------------------------------------------------------ CSRF
def _logged_in(app, user="low_user"):
    c = app.test_client()
    return c, login(c, user).get_json()["csrf_token"]


def test_post_without_token_rejected_in_secure_mode(make_app, audit_events):
    c, _ = _logged_in(make_app(True))
    r = c.post("/form", data={"x": "1"})
    assert r.status_code == 403
    assert any(e["action"] == "CSRF_REJECTED" for e in audit_events)


def test_post_with_wrong_token_rejected(make_app):
    c, _ = _logged_in(make_app(True))
    assert c.post("/form", data={"csrf_token": "wrong"}).status_code == 403


def test_post_with_form_token_accepted(make_app):
    c, _ = _logged_in(make_app(True))
    token = c.get("/form-page").get_data(as_text=True)               # {{ csrf_token() }} in a template
    assert c.post("/form", data={"csrf_token": token}).status_code == 200


def test_post_with_header_token_accepted(make_app):
    c, token = _logged_in(make_app(True))
    assert c.post("/form", headers={"X-CSRF-Token": token}).status_code == 200


def test_token_of_another_session_rejected(make_app):
    app = make_app(True)
    victim, _ = _logged_in(app, "low_user")
    _, attacker_token = _logged_in(app, "mid_user")
    assert victim.post("/form", headers={"X-CSRF-Token": attacker_token}).status_code == 403


def test_csrf_not_enforced_in_vulnerable_mode(make_app):
    c, _ = _logged_in(make_app(False))
    assert c.post("/form", data={"x": "1"}).status_code == 200


def test_get_requests_need_no_token(make_app):
    c, _ = _logged_in(make_app(True))
    assert c.get("/dashboard").status_code == 200


def test_anonymous_post_goes_to_login_not_csrf_error(make_app):
    r = make_app(True).test_client().post("/form", data={"x": "1"})
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_login_form_works_without_csrf_token(make_app):
    r = make_app(True).test_client().post("/login", data={"username": "low_user", "password": PW})
    assert r.status_code == 302


def test_logout_form_needs_csrf_token(make_app):
    c, token = _logged_in(make_app(True))
    assert c.post("/logout").status_code == 403
    assert c.post("/logout", headers={"X-CSRF-Token": token}).status_code in (200, 302)


def test_api_post_uses_signature_instead_of_csrf(make_app):
    import secrets, time
    app = make_app(True)
    c = app.test_client()
    key = login(c, "low_user").get_json()["request_key"]
    ts, nonce = int(time.time()), secrets.token_hex(8)
    headers = {"X-Timestamp": str(ts), "X-Nonce": nonce,
               "X-Signature": sign_request(key, "POST", "/api/echo", ts, nonce, b"hi")}
    assert c.post("/api/echo", data=b"hi", headers=headers).status_code == 200
    assert c.post("/api/echo", data=b"hi").status_code == 401         # unsigned API POST is refused
