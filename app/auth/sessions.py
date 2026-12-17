# OWNER: Amina (Security + Testing layer)
# PURPOSE: server-side sessions stored in the 'sessions' table.
# - The cookie holds a random id; the DB stores only its SHA-256, so a DB leak does not leak live sessions.
# - Every login creates a NEW id (prevents session fixation).
import hashlib
import os
import secrets

from app import db
from app.security.common import now, secure_mode

SESSION_COOKIE = "hv_session"
SESSION_TTL = 3600  # seconds


def _hash(sid: str) -> str:
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def create_session(user_id: int) -> dict:
    sid = secrets.token_urlsafe(32)
    request_key = secrets.token_hex(32)   # HMAC key for replay protection
    csrf = secrets.token_urlsafe(24)
    t = now()
    db.execute(
        "INSERT INTO sessions(id, user_id, request_key, csrf_token, created_at, expires_at) VALUES (?,?,?,?,?,?)",
        (_hash(sid), user_id, request_key, csrf, t, t + SESSION_TTL),
    )
    return {"sid": sid, "request_key": request_key, "csrf_token": csrf}


def load_session(sid):
    if not sid or not isinstance(sid, str) or len(sid) > 200:
        return None
    row = db.query_one("SELECT * FROM sessions WHERE id = ?", (_hash(sid),))
    if not row:
        return None
    row = dict(row)
    if row["expires_at"] <= now():
        db.execute("DELETE FROM sessions WHERE id = ?", (row["id"],))
        return None
    return row


def destroy_session(sid) -> None:
    if sid:
        db.execute("DELETE FROM sessions WHERE id = ?", (_hash(sid),))


def purge_expired() -> None:
    db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now(),))


def set_session_cookie(resp, sid: str) -> None:
    secure = secure_mode()
    resp.set_cookie(
        SESSION_COOKIE,
        sid,
        max_age=SESSION_TTL,
        httponly=secure,                       # JS cannot read it (secure mode)
        samesite="Lax" if secure else None,    # blocks cross-site POSTs (secure mode)
        # 'Secure' needs HTTPS. Set COOKIE_SECURE=1 in .env when you serve over HTTPS.
        secure=secure and os.getenv("COOKIE_SECURE", "0") == "1",
    )


def clear_session_cookie(resp) -> None:
    resp.delete_cookie(SESSION_COOKIE)
