# OWNER: Amina (Security + Testing layer)
# PURPOSE: ORIGINAL CONTRIBUTION - replay-attack protection for /api routes.
#
# Every protected request must carry:
#   X-Timestamp : unix seconds
#   X-Nonce     : random hex, 16 to 64 chars, used once
#   X-Signature : HMAC_SHA256(session.request_key,
#                   METHOD \n PATH_WITH_QUERY \n X-Timestamp \n X-Nonce \n SHA256_hex(body))
# The server rejects a request when the signature is wrong, the timestamp is more than 30 s from
# server time, or the nonce was already used. Order matters: the signature is verified BEFORE the
# nonce is stored, so unauthenticated callers cannot fill the nonce table.
# SECURE_MODE=0: the decorator does nothing, so a captured request can be replayed forever.
import functools
import hashlib
import hmac
import re
import sqlite3

from flask import jsonify, request

from app import db
from app.auth.decorators import current_session, current_user
from app.security import events
from app.security.common import now, secure_mode

WINDOW_SECONDS = 30
_NONCE_RE = re.compile(r"[0-9a-f]{16,64}")


def sign_request(request_key: str, method: str, path_with_query: str, timestamp, nonce: str, body: bytes = b"") -> str:
    """Client-side helper (used by the demo script and tests). The server uses the same function."""
    body_hash = hashlib.sha256(body or b"").hexdigest()
    message = "\n".join([method.upper(), path_with_query, str(timestamp), nonce, body_hash])
    return hmac.new(request_key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def _path_with_query() -> str:
    qs = request.query_string.decode("utf-8", "replace")
    return request.path + ("?" + qs if qs else "")


def _reject(reason: str, status: int = 401):
    user = current_user()
    item_id = (request.view_args or {}).get("item_id")
    events.log(user["id"] if user else None, "REPLAY_REJECTED", item_id, "DENIED", f"{reason}: {request.method} {request.path}")
    return jsonify(error=reason), status


def require_signed(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not secure_mode():
            return view(*args, **kwargs)

        session = current_session()
        if session is None:
            return jsonify(error="authentication required"), 401

        timestamp = request.headers.get("X-Timestamp", "")
        nonce = request.headers.get("X-Nonce", "")
        signature = request.headers.get("X-Signature", "")
        if not (timestamp and nonce and signature):
            return _reject("missing replay-protection headers")
        # ASCII digits only, and a sane length: str.isdigit() is also True for characters such as
        # '\u00b2' that int() cannot parse, which turned a malformed header into a 500 error.
        if not (timestamp.isascii() and timestamp.isdigit() and len(timestamp) <= 12) \
                or not _NONCE_RE.fullmatch(nonce):
            return _reject("malformed timestamp or nonce")

        expected = sign_request(session["request_key"], request.method, _path_with_query(),
                                timestamp, nonce, request.get_data())
        if not hmac.compare_digest(expected, signature):
            return _reject("bad signature")

        t = now()
        if abs(t - int(timestamp)) > WINDOW_SECONDS:
            return _reject("stale or future timestamp")

        # Store the nonce. The PRIMARY KEY makes this atomic: the second use fails.
        try:
            db.execute("INSERT INTO nonces(nonce, session_id, ts) VALUES (?,?,?)",
                       (nonce, session["id"], int(timestamp)))
        except sqlite3.IntegrityError:
            return _reject("replay detected (nonce already used)")

        # Nonces older than 2 windows can never be accepted again, so they can be deleted.
        db.execute("DELETE FROM nonces WHERE ts < ?", (t - 2 * WINDOW_SECONDS,))
        return view(*args, **kwargs)
    return wrapped
