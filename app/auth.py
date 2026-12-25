# OWNER: Amina (Authentication, security controls, testing & demos)
# PURPOSE: authentication and request identity in one concept-based module:
#   passwords, sessions, login/logout, account lockout, rate limiting, decorators and
#   the global CSRF guard for HTML forms.
#
# SECURE_MODE=1:
#   * Argon2id password hashes with per-password random salts (old MD5 hashes upgrade on login).
#   * Random session ids stored only as SHA-256; cookies are HttpOnly/SameSite=Lax.
#   * Parameterized login query, generic errors, account lockout after 5 failures,
#     per-IP login rate limiting, CSRF checks on unsafe HTML form requests.
# SECURE_MODE=0 (intentionally vulnerable classroom demos):
#   * MD5 passwords, string-built login SQL (A03), no lockout, no rate limit,
#     no CSRF checks, verbose database errors.
import functools
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import Blueprint, abort, g, jsonify, make_response, redirect, render_template, request, url_for

from app import db, security
from app.security import body_fields, client_ip, now, secure_mode, wants_json

bp = Blueprint("auth", __name__)

# ---------------------------------------------------------------- constants
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
LOGIN_LIMIT = 10      # login POSTs ...
LOGIN_WINDOW = 60     # ... per IP per this many seconds
MAX_PASSWORD_LEN = 128
USERNAME_RE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")
GENERIC_ERROR = "Invalid username or password."

SESSION_COOKIE = "hv_session"
SESSION_TTL = 3600  # seconds

# ---------------------------------------------------------------- password hashing
# Production defaults are Argon2id's library defaults. Tests lower these through the environment
# so the test suite does not spend minutes hashing passwords.
password_hasher = PasswordHasher(
    time_cost=int(os.getenv("ARGON2_TIME_COST", "3")),
    memory_cost=int(os.getenv("ARGON2_MEMORY_COST", "65536")),
    parallelism=int(os.getenv("ARGON2_PARALLELISM", "4")),
)
MD5_RE = re.compile(r"[0-9a-f]{32}")
_dummy_password_hash = None


def _md5_hex(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # noqa: S324 (intentional, vulnerable mode)


def hash_password(password: str) -> str:
    # Argon2id generates a fresh salt and encodes it with the cost settings
    # and digest. Memory cost is measured in KiB; guessing many passwords
    # in parallel requires substantial memory even with a copy of the DB.
    if secure_mode():
        return password_hasher.hash(password)
    return _md5_hex(password)


def verify_password(password: str, stored: str) -> bool:
    # Verification uses the salt and settings in the stored string. Hashing
    # again with a fresh salt and comparing strings would reject valid users.
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    if stored.startswith("$argon2"):
        try:
            return password_hasher.verify(stored, password)
        except (VerificationError, InvalidHashError):
            return False
    if MD5_RE.fullmatch(stored):
        return hmac.compare_digest(_md5_hex(password), stored)
    return False


def needs_rehash(stored: str) -> bool:
    """In secure mode, old MD5 (or weaker Argon2) hashes are upgraded after a good login."""
    if not secure_mode():
        return False
    if not stored.startswith("$argon2"):
        return True
    return password_hasher.check_needs_rehash(stored)


def dummy_verify(password: str) -> None:
    """Do comparable work for unknown users to reduce timing differences."""
    global _dummy_password_hash
    if _dummy_password_hash is None:
        _dummy_password_hash = password_hasher.hash("hiervault-dummy-password")
    try:
        password_hasher.verify(_dummy_password_hash, password)
    except (VerificationError, InvalidHashError):
        pass


# ---------------------------------------------------------------- server-side sessions
def hash_session_id(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def create_session(user_id: int) -> dict:
    # Generate independent random secrets: possession of a CSRF token must
    # neither authenticate a browser nor allow someone to sign API calls.
    session_id = secrets.token_urlsafe(32)
    request_key = secrets.token_hex(32)   # HMAC key for replay protection
    csrf_value = secrets.token_urlsafe(24)
    created_at = now()
    db.execute(
        "INSERT INTO sessions(id, user_id, request_key, csrf_token, created_at, expires_at) VALUES (?,?,?,?,?,?)",
        (hash_session_id(session_id), user_id, request_key, csrf_value,
         created_at, created_at + SESSION_TTL),
    )
    return {"session_id": session_id, "request_key": request_key, "csrf_token": csrf_value}


def load_session(session_id):
    """Load a server-side session by its raw cookie value, or return None."""
    if not session_id or not isinstance(session_id, str) or len(session_id) > 200:
        return None
    row = db.query_one("SELECT * FROM sessions WHERE id = ?", (hash_session_id(session_id),))
    if not row:
        return None
    row = dict(row)
    # A missing or corrupt expiry is never permission to stay signed in.
    if not isinstance(row["expires_at"], int) or row["expires_at"] <= now():
        db.execute("DELETE FROM sessions WHERE id = ?", (row["id"],))
        return None
    return row


def destroy_session(session_id) -> None:
    if session_id:
        db.execute("DELETE FROM sessions WHERE id = ?", (hash_session_id(session_id),))


def purge_expired() -> None:
    db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now(),))


def set_session_cookie(resp, session_id: str) -> None:
    secure = secure_mode()
    resp.set_cookie(
        SESSION_COOKIE,
        session_id,
        max_age=SESSION_TTL,
        httponly=secure,                       # JS cannot read it (secure mode)
        samesite="Lax" if secure else None,    # blocks cross-site POSTs (secure mode)
        # 'Secure' needs HTTPS. Set COOKIE_SECURE=1 in .env when you serve over HTTPS.
        # Local HTTP demos still work; HTTPS sessions stay on encrypted links.
        secure=secure and (request.is_secure or os.getenv("COOKIE_SECURE", "0") == "1"),
    )


def clear_session_cookie(resp) -> None:
    resp.delete_cookie(SESSION_COOKIE)


# ---------------------------------------------------------------- request identity and decorators
_USER_FIELDS = ("id", "username", "department_id", "clearance", "integrity", "role")


def load_request_user() -> None:
    # g lives for one request. Re-read permissions on the next request so
    # an admin's changes take effect without waiting for session expiry.
    # Only the session id comes from the browser; roles come from SQLite.
    if getattr(g, "_hv_loaded", False):
        return
    g._hv_loaded = True
    g._hv_user = None
    g._hv_session = None
    session = load_session(request.cookies.get(SESSION_COOKIE))
    if not session:
        return
    user = db.get_user(session["user_id"])
    if not user:
        return
    user = dict(user)
    g._hv_session = session
    g._hv_user = {key: user.get(key) for key in _USER_FIELDS}   # never includes password_hash


def current_user():
    """User dict {id, username, department_id, clearance, integrity, role} or None."""
    load_request_user()
    return g._hv_user


def current_session():
    """The session row (includes request_key and csrf_token) or None."""
    load_request_user()
    return g._hv_session


def unauthenticated_response():
    if wants_json():
        return jsonify(error="authentication required"), 401
    return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return unauthenticated_response()
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """@role_required('admin') or @role_required('admin', 'officer')."""
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                return unauthenticated_response()
            if user["role"] not in roles:
                if wants_json():
                    return jsonify(error="forbidden"), 403
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---------------------------------------------------------------- rate limiting (SECURE_MODE=1)
class SlidingWindowLimiter:
    """Per-key sliding-window limiter kept in memory (sufficient for this single-process demo)."""

    def __init__(self):
        self._hit_history = defaultdict(deque)
        self._last_logged = {}
        self._lock = threading.Lock()

    def hit(self, key, limit, window):
        """Return (allowed, retry_after_seconds). Blocked attempts are NOT recorded,
        so an attacker cannot extend the block by hammering."""
        with self._lock:
            # Read elapsed time inside the lock so concurrent hits enter the
            # queue in timestamp order, even if the system clock changes.
            current_time = time.monotonic()
            timestamps = self._hit_history[key]
            while timestamps and timestamps[0] <= current_time - window:
                timestamps.popleft()
            if len(timestamps) >= limit:
                return False, int(timestamps[0] + window - current_time) + 1
            timestamps.append(current_time)
            if len(self._hit_history) > 10000:   # keep memory bounded
                stale_keys = [stale_key for stale_key, history in self._hit_history.items()
                              if not history or history[-1] <= current_time - window]
                for stale_key in stale_keys:
                    self._hit_history.pop(stale_key, None)
                    self._last_logged.pop(stale_key, None)
            return True, 0

    def should_log(self, key, window):
        """Log a block at most once per window so a flood cannot flood the audit log."""
        current_time = time.monotonic()
        with self._lock:
            last = self._last_logged.get(key)
            if last is None or current_time - last >= window:
                self._last_logged[key] = current_time
                return True
            return False

    def reset(self):
        with self._lock:
            self._hit_history.clear()
            self._last_logged.clear()


rate_limiter = SlidingWindowLimiter()


def rate_limit(limit, window, scope="default", methods=("POST",)):
    """Reject excessive requests per client IP in secure mode."""
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if secure_mode() and request.method in methods:
                key = f"{scope}:{client_ip()}"
                allowed, retry_after = rate_limiter.hit(key, limit, window)
                if not allowed:
                    if rate_limiter.should_log(key, window):
                        security.log_security_event(
                            None, "RATE_LIMITED", None, "DENIED",
                            f"{scope} limit from {client_ip()}")
                    message = "Too many requests. Please slow down."
                    if wants_json():
                        response = make_response(jsonify(ok=False, error=message), 429)
                    else:
                        response = make_response(message, 429)
                    response.headers["Retry-After"] = str(retry_after)
                    return response
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---------------------------------------------------------------- login / logout routes
def safe_next_url(target):
    """Only allow same-site relative paths (prevents open redirects)."""
    if not target or not isinstance(target, str):
        return ""
    # Accept one leading slash only. Reject controls that browsers strip
    # before navigation, and backslashes that some interpret as slashes.
    if not target.startswith("/") or target.startswith("//") or "\\" in target or not target.isprintable():
        return ""
    return target


def login_error_response(message, status, next_url=""):
    if wants_json():
        return jsonify(ok=False, error=message), status
    return render_template("login.html", error=message, next=next_url), status


def issue_session_response(user, next_url=""):
    purge_expired()
    session = create_session(user["id"])          # always a NEW id
    security.log_security_event(user["id"], "LOGIN_OK", None, "OK", "")
    if wants_json():
        resp = jsonify(ok=True, csrf_token=session["csrf_token"], request_key=session["request_key"],
                       user={"id": user["id"], "username": user["username"], "role": user["role"]})
    else:
        resp = redirect(next_url or "/dashboard")
    set_session_cookie(resp, session["session_id"])
    return resp


def record_failed_login(user, current_time):
    # Serialize the increment and the threshold decision. A second failure
    # waits for this transaction, then sees the new count or active lock.
    conn = db.get_db()
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT failed_attempts, locked_until FROM users WHERE id=?", (user["id"],)).fetchone()
        if not row or (row["locked_until"] or 0) > current_time:
            return
        count = (row["failed_attempts"] or 0) + 1
        locked = count >= MAX_FAILED_ATTEMPTS
        conn.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                     (0 if locked else count, current_time + LOCKOUT_SECONDS if locked else 0, user["id"]))
    # Audit only after releasing SQLite's write lock: logging also writes.
    security.log_security_event(user["id"], "LOGIN_FAIL", None, "FAIL", "wrong password")
    if locked:
        security.log_security_event(
            user["id"], "ACCOUNT_LOCKED", None, "DENIED",
            f"locked {LOCKOUT_SECONDS}s after {MAX_FAILED_ATTEMPTS} failures")


def login_secure(username, password, next_url):
    if not USERNAME_RE.fullmatch(username) or not (1 <= len(password) <= MAX_PASSWORD_LEN):
        dummy_verify(password[:MAX_PASSWORD_LEN])
        security.log_security_event(None, "LOGIN_FAIL", None, "FAIL", "invalid input format")
        return login_error_response(GENERIC_ERROR, 401, next_url)

    user = db.get_user_by_username(username)          # parameterized (Kundi's db layer)
    user = dict(user) if user else None
    current_time = now()

    # Lockout is checked BEFORE the password, so a locked account cannot be guessed at all.
    # (Telling the user it is locked reveals the username exists; accepted for usability, see docs/stride.md.)
    if user and (user.get("locked_until") or 0) > current_time:
        security.log_security_event(user["id"], "LOGIN_FAIL", None, "DENIED", "account locked")
        minutes = max(1, (user["locked_until"] - current_time + 59) // 60)
        return login_error_response(
            f"Account temporarily locked. Try again in {minutes} minute(s).", 423, next_url)

    if user is None:
        dummy_verify(password)
        security.log_security_event(None, "LOGIN_FAIL", None, "FAIL", f"unknown user {username}")
        return login_error_response(GENERIC_ERROR, 401, next_url)

    if not verify_password(password, user["password_hash"]):
        record_failed_login(user, current_time)
        return login_error_response(GENERIC_ERROR, 401, next_url)

    # Hashing is deliberately slow. A parallel request may have locked the
    # account or changed the password in the meantime. Reset counters only
    # if the credential we actually verified is still valid and unlocked.
    stored = user["password_hash"]
    replacement = hash_password(password) if needs_rehash(stored) else stored
    conn = db.get_db()
    with conn:
        updated = conn.execute(
            "UPDATE users SET failed_attempts=0, locked_until=0, password_hash=?"
            " WHERE id=? AND password_hash=? AND COALESCE(locked_until,0)<=?",
            (replacement, user["id"], stored, now()),
        )
    if not updated.rowcount:
        security.log_security_event(user["id"], "LOGIN_FAIL", None, "DENIED", "account changed during login")
        return login_error_response(GENERIC_ERROR, 401, next_url)
    return issue_session_response(user, next_url)


def login_vulnerable(username, password, next_url):
    # SECURE_MODE=0 (intentionally vulnerable, A03): user input is pasted into the SQL string.
    #   username:  admin' --        or        ' OR '1'='1' --
    sql = "SELECT * FROM users WHERE username = '%s' AND password_hash = '%s'" % (
        username, hash_password(password))
    try:
        row = db.query_one(sql)
    except Exception as exc:                          # verbose errors: also leaks information
        return login_error_response(f"Database error: {exc} | query: {sql}", 500, next_url)
    if not row:
        security.log_security_event(None, "LOGIN_FAIL", None, "FAIL", f"vulnerable login failed for {username}")
        return login_error_response(GENERIC_ERROR, 401, next_url)
    return issue_session_response(dict(row), next_url)       # no lockout, no rate limit


@bp.route("/login", methods=["GET", "POST"])
@rate_limit(LOGIN_LIMIT, LOGIN_WINDOW, scope="login")
def login():
    next_url = safe_next_url(request.values.get("next"))
    if request.method == "GET":
        return render_template("login.html", error=None, next=next_url)

    # Before login there is no session token. Reject foreign browser form
    # submissions while allowing CLI clients that omit browser headers.
    if secure_mode():
        origin = request.headers.get("Origin")
        if request.headers.get("Sec-Fetch-Site") == "cross-site" or (
                origin and origin != request.host_url.rstrip("/")):
            return login_error_response("Open the sign-in page directly and try again.", 403)

    fields = body_fields()
    username, password = fields.get("username"), fields.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return login_error_response("Username and password are required.", 400, next_url)

    if secure_mode():
        return login_secure(username, password, next_url)
    return login_vulnerable(username, password, next_url)


@bp.route("/logout", methods=["POST"])
def logout():
    user = current_user()
    if user:
        destroy_session(request.cookies.get(SESSION_COOKIE))
        security.log_security_event(user["id"], "LOGOUT", None, "OK", "")
    resp = jsonify(ok=True) if wants_json() else redirect(url_for("auth.login"))
    clear_session_cookie(resp)
    return resp


# ---------------------------------------------------------------- CSRF guard and template helper
@bp.before_app_request
def csrf_guard():
    if not secure_mode() or request.method not in security.UNSAFE_METHODS:
        return None
    if request.endpoint in (None, "static", "auth.login") or request.path.startswith("/api/"):
        return None
    if current_user() is None:
        return None                                    # route's own login_required answers
    if security.check_csrf():
        return None
    return security.reject_csrf()


@bp.app_context_processor
def template_helpers():
    return {"csrf_token": security.csrf_token}
