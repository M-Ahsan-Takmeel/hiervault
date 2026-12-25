# OWNER: Amina (Authentication, security controls, testing & demos)
# PURPOSE: shared security helpers, CSRF protection, replay protection and the event bridge
# to the audit log. Every module uses the same SECURE_MODE interpretation and validation here.
#
# SECURE_MODE=1: strict configuration, parameterized inputs, CSRF checks, HMAC-signed API calls.
# SECURE_MODE=0: intentional classroom weaknesses (no CSRF, unsigned/replayable API calls,
#                string-built SQL in auth/db) live only where marked.
import functools
import hashlib
import hmac
import os
import re
import sqlite3
import time
import warnings

from flask import abort, current_app, has_app_context, jsonify, render_template, request

from app import db


# ---------------------------------------------------------------- mode and shared helpers
def configured_mode() -> bool:
    """Only an explicit opt-out may enable the intentionally unsafe demo."""
    value = os.getenv("SECURE_MODE", "1").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    if value == "":
        # Historical configuration contract: an explicitly blank value
        # selects the classroom build. Never silently accept that choice.
        warnings.warn("Blank SECURE_MODE enables the vulnerable demo. Set 1 for security.", RuntimeWarning)
        return False
    raise RuntimeError("Invalid SECURE_MODE. Use 1 for secure or 0 for the isolated demo.")


def secure_mode() -> bool:
    """True when SECURE_MODE=1. Works inside and outside a Flask app context."""
    if has_app_context():
        return current_app.config["SECURE_MODE"]
    return configured_mode()


def body_fields():
    """Forms and JSON share validation. A malformed object must never become an empty edit."""
    if not request.is_json:
        return request.form
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400)
    # JSON escapes can represent lone Unicode surrogates that SQLite,
    # password hashing and UTF-8 encryption cannot encode.
    try:
        for value in data.values():
            if isinstance(value, str):
                value.encode("utf-8")
    except UnicodeEncodeError:
        abort(400)
    return data


def whole_number(raw, name, lo, hi):
    """Parse an integer field and reject floats, booleans and out-of-range values."""
    # Python's int(True) and int(1.9) both produce 1. Neither is a valid
    # user selection for an access level or a view budget.
    if type(raw) not in (int, str):
        raise ValueError(f"{name} must be a whole number")
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be a whole number") from None
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return value


def now() -> int:
    return int(time.time())


def client_ip() -> str:
    # remote_addr only. X-Forwarded-For is attacker-controlled unless a trusted
    # proxy sets it, so we deliberately do not read it.
    return request.remote_addr or "unknown"


def wants_json() -> bool:
    """API routes, JSON bodies and Accept: application/json get JSON answers."""
    if request.path.startswith("/api/") or request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


# ---------------------------------------------------------------- security event bridge
def _clean_event_detail(text: str, limit: int = 200) -> str:
    # Strip control characters so nobody can forge extra audit lines.
    return "".join(ch for ch in str(text) if ch.isprintable())[:limit]


def log_security_event(user_id, action, item_id=None, result="OK", detail=""):
    """Send one cleaned security event to Kundi's audit chain.

    Cleaning removes control characters, not secrets. Callers must omit
    passwords, tokens and document content. The real audit backend is
    required so an import failure cannot silently downgrade to console logs.
    """
    from app import audit

    audit.log_event(user_id, action, item_id, result, _clean_event_detail(detail))


# ---------------------------------------------------------------- CSRF (HTML forms, SECURE_MODE=1)
UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _current_session():
    # Delayed import avoids a cycle: auth imports security for shared helpers,
    # while security calls auth's request-scoped session loader at runtime.
    from app import auth
    return auth.current_session()


def _current_user():
    from app import auth
    return auth.current_user()


def csrf_token() -> str:
    """Token of the current session (use in templates: {{ csrf_token() }})."""
    session = _current_session()
    return session["csrf_token"] if session else ""


def check_csrf() -> bool:
    session = _current_session()
    if not session:
        return False
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    # The cookie travels automatically; a same-site form must also supply a
    # session-specific token. compare_digest accepts ASCII strings only.
    return sent.isascii() and hmac.compare_digest(sent, session["csrf_token"])


def reject_csrf():
    user = _current_user()
    log_security_event(user["id"] if user else None, "CSRF_REJECTED", None, "DENIED",
                       f"{request.method} {request.path}")
    if wants_json():
        return jsonify(error="CSRF token missing or invalid"), 403
    return render_template("error.html", code=403,
                           message="CSRF token missing or invalid. Reload the form and try again."), 403


def csrf_protect(view):
    """Explicit CSRF guard for routes that modify data. A global guard also runs in auth.py."""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if secure_mode() and request.method in UNSAFE_METHODS and not check_csrf():
            return reject_csrf()
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------- replay protection (/api, SECURE_MODE=1)
# Every protected request must carry:
#   X-Timestamp : unix seconds
#   X-Nonce     : random hex, 16 to 64 chars, used once
#   X-Signature : HMAC_SHA256(session.request_key,
#                   METHOD \n PATH_WITH_QUERY \n X-Timestamp \n X-Nonce \n SHA256_hex(body))
# The server rejects a request when the signature is wrong, the timestamp is more than 30 s from
# server time, or the nonce was already used. Order matters: the signature is verified BEFORE the
# nonce is stored, so unauthenticated callers cannot fill the nonce table.
# SECURE_MODE=0: the decorator does nothing, so a captured request can be replayed forever.
WINDOW_SECONDS = 30
NONCE_RE = re.compile(r"[0-9a-f]{16,64}")


def sign_request(request_key: str, method: str, path_with_query: str, timestamp, nonce: str,
                 body: bytes = b"") -> str:
    """Client-side helper (used by the demo script and tests). The server uses the same function."""
    body_hash = hashlib.sha256(body or b"").hexdigest()
    message = "\n".join([method.upper(), path_with_query, str(timestamp), nonce, body_hash])
    return hmac.new(request_key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def path_with_query() -> str:
    qs = request.query_string.decode("utf-8", "replace")
    return request.path + ("?" + qs if qs else "")


def reject_replay(reason: str, status: int = 401):
    user = _current_user()
    item_id = (request.view_args or {}).get("item_id")
    log_security_event(user["id"] if user else None, "REPLAY_REJECTED", item_id, "DENIED",
                       f"{reason}: {request.method} {request.path}")
    return jsonify(error=reason), status


def require_signed(view):
    """Require a fresh, correctly signed, single-use HMAC request on /api routes in secure mode."""
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not secure_mode():
            return view(*args, **kwargs)

        session = _current_session()
        if session is None:
            return jsonify(error="authentication required"), 401

        timestamp = request.headers.get("X-Timestamp", "")
        nonce = request.headers.get("X-Nonce", "")
        signature = request.headers.get("X-Signature", "")
        if not (timestamp and nonce and signature):
            return reject_replay("missing replay-protection headers")
        # ASCII digits only, and a sane length: str.isdigit() is also True for characters such as
        # '\u00b2' that int() cannot parse, which turned a malformed header into a 500 error.
        if not (timestamp.isascii() and timestamp.isdigit() and len(timestamp) <= 12) \
                or not NONCE_RE.fullmatch(nonce):
            return reject_replay("malformed timestamp or nonce")

        expected = sign_request(session["request_key"], request.method, path_with_query(),
                                timestamp, nonce, request.get_data())
        # A SHA-256 hex digest has 64 ASCII characters. Reject malformed
        # headers before constant-time comparison, without spending the nonce.
        if len(signature) != 64 or not signature.isascii() \
                or not hmac.compare_digest(expected, signature):
            return reject_replay("bad signature")

        current_time = now()
        if abs(current_time - int(timestamp)) > WINDOW_SECONDS:
            return reject_replay("stale or future timestamp")

        # Store the nonce. The PRIMARY KEY makes this atomic: the second use fails.
        try:
            db.execute("INSERT INTO nonces(nonce, session_id, ts) VALUES (?,?,?)",
                       (nonce, session["id"], int(timestamp)))
        except sqlite3.IntegrityError:
            return reject_replay("replay detected (nonce already used)")

        # Nonces older than 2 windows can never be accepted again, so they can be deleted.
        db.execute("DELETE FROM nonces WHERE ts < ?", (current_time - 2 * WINDOW_SECONDS,))
        return view(*args, **kwargs)
    return wrapped
