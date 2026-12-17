# OWNER: Amina (Security + Testing layer)
# PURPOSE: /login, /logout, lockout, SQL-injection demo, global CSRF guard.
#   SECURE_MODE=1 : input validation, parameterized SQL, Argon2, lockout, rate limit, generic errors, CSRF.
#   SECURE_MODE=0 : string-built SQL, MD5, no lockout, no rate limit, verbose DB errors.
import re
from urllib.parse import urlparse

from flask import jsonify, redirect, render_template, request, url_for

from app import db
from app.auth import bp
from app.auth import decorators, passwords, ratelimit, sessions
from app.security import csrf, events
from app.security.common import now, secure_mode, wants_json

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
LOGIN_LIMIT = 10      # login POSTs ...
LOGIN_WINDOW = 60     # ... per IP per this many seconds
MAX_PASSWORD_LEN = 128
USERNAME_RE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")
GENERIC_ERROR = "Invalid username or password."


# ---------------------------------------------------------------- helpers
def _safe_next(target):
    """Only allow same-site relative paths (prevents open redirects)."""
    if not target or not isinstance(target, str):
        return ""
    if "\\" in target or "\r" in target or "\n" in target:
        return ""
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//"):
        return ""
    return target


def _credentials():
    data = request.get_json(silent=True) if request.is_json else None
    source = data if isinstance(data, dict) else request.form
    return source.get("username"), source.get("password")


def _login_error(message, status, next_url=""):
    if wants_json():
        return jsonify(ok=False, error=message), status
    return render_template("login.html", error=message, next=next_url), status


def _issue_session(user, next_url=""):
    sessions.purge_expired()
    sess = sessions.create_session(user["id"])          # always a NEW id
    events.log(user["id"], "LOGIN_OK", None, "OK", "")
    if wants_json():
        resp = jsonify(ok=True, csrf_token=sess["csrf_token"], request_key=sess["request_key"],
                       user={"id": user["id"], "username": user["username"], "role": user["role"]})
    else:
        resp = redirect(next_url or "/dashboard")
    sessions.set_session_cookie(resp, sess["sid"])
    return resp


# ---------------------------------------------------------------- login
@bp.route("/login", methods=["GET", "POST"])
@ratelimit.rate_limit(LOGIN_LIMIT, LOGIN_WINDOW, scope="login")
def login():
    next_url = _safe_next(request.values.get("next"))
    if request.method == "GET":
        return render_template("login.html", error=None, next=next_url)

    username, password = _credentials()
    if not isinstance(username, str) or not isinstance(password, str):
        return _login_error("Username and password are required.", 400, next_url)

    if secure_mode():
        return _login_secure(username, password, next_url)
    return _login_vulnerable(username, password, next_url)


def _login_secure(username, password, next_url):
    if not USERNAME_RE.fullmatch(username) or not (1 <= len(password) <= MAX_PASSWORD_LEN):
        passwords.dummy_verify(password[:MAX_PASSWORD_LEN])
        events.log(None, "LOGIN_FAIL", None, "FAIL", "invalid input format")
        return _login_error(GENERIC_ERROR, 401, next_url)

    user = db.get_user_by_username(username)          # parameterized (Kundi's db layer)
    user = dict(user) if user else None
    t = now()

    # Lockout is checked BEFORE the password, so a locked account cannot be guessed at all.
    # (Telling the user it is locked reveals the username exists; accepted for usability, see docs/stride.md.)
    if user and (user.get("locked_until") or 0) > t:
        events.log(user["id"], "LOGIN_FAIL", None, "DENIED", "account locked")
        minutes = max(1, (user["locked_until"] - t + 59) // 60)
        return _login_error(f"Account temporarily locked. Try again in {minutes} minute(s).", 423, next_url)

    if user is None:
        passwords.dummy_verify(password)
        events.log(None, "LOGIN_FAIL", None, "FAIL", f"unknown user {username}")
        return _login_error(GENERIC_ERROR, 401, next_url)

    if not passwords.verify_password(password, user["password_hash"]):
        _register_failure(user, t)
        return _login_error(GENERIC_ERROR, 401, next_url)

    # Success: reset counters, upgrade an old MD5 hash to Argon2.
    db.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (user["id"],))
    if passwords.needs_rehash(user["password_hash"]):
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                   (passwords.hash_password(password), user["id"]))
    return _issue_session(user, next_url)


def _register_failure(user, t):
    db.execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?", (user["id"],))
    fresh = db.get_user(user["id"])
    events.log(user["id"], "LOGIN_FAIL", None, "FAIL", "wrong password")
    if fresh and (fresh["failed_attempts"] or 0) >= MAX_FAILED_ATTEMPTS:
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                   (t + LOCKOUT_SECONDS, user["id"]))
        events.log(user["id"], "ACCOUNT_LOCKED", None, "DENIED",
                   f"locked {LOCKOUT_SECONDS}s after {MAX_FAILED_ATTEMPTS} failures")


def _login_vulnerable(username, password, next_url):
    # INTENTIONALLY VULNERABLE (A03): user input is pasted into the SQL string.
    #   username:  admin' --        or        ' OR '1'='1' --
    sql = "SELECT * FROM users WHERE username = '%s' AND password_hash = '%s'" % (
        username, passwords.hash_password(password))
    try:
        row = db.query_one(sql)
    except Exception as exc:                          # verbose errors: also leaks information
        return _login_error(f"Database error: {exc} | query: {sql}", 500, next_url)
    if not row:
        events.log(None, "LOGIN_FAIL", None, "FAIL", f"vulnerable login failed for {username}")
        return _login_error(GENERIC_ERROR, 401, next_url)
    return _issue_session(dict(row), next_url)       # no lockout, no rate limit


# ---------------------------------------------------------------- logout
@bp.route("/logout", methods=["POST"])
def logout():
    user = decorators.current_user()
    if user:
        sessions.destroy_session(request.cookies.get(sessions.SESSION_COOKIE))
        events.log(user["id"], "LOGOUT", None, "OK", "")
    resp = jsonify(ok=True) if wants_json() else redirect(url_for("auth.login"))
    sessions.clear_session_cookie(resp)
    return resp


# ---------------------------------------------------------------- CSRF (global guard + template helper)
@bp.before_app_request
def _csrf_guard():
    if not secure_mode() or request.method not in csrf.UNSAFE_METHODS:
        return None
    if request.endpoint in (None, "static", "auth.login") or request.path.startswith("/api/"):
        return None
    if decorators.current_user() is None:
        return None                                    # route's own login_required answers
    if csrf.check_csrf():
        return None
    return csrf.reject_csrf()


@bp.app_context_processor
def _template_helpers():
    return {"csrf_token": csrf.csrf_token}
