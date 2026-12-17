# OWNER: Amina (Security + Testing layer)
# PURPOSE: CSRF protection for HTML forms (SECURE_MODE only).
# A global guard in app/auth/routes.py checks every logged-in POST/PUT/PATCH/DELETE automatically,
# so Ahsan only has to put {{ csrf_token() }} in forms. @csrf_protect is also available for explicit use.
# Exempt: /login (no session yet) and /api/* (protected by @require_signed instead).
import functools
import hmac

from flask import jsonify, request

from app.auth.decorators import current_session, current_user
from app.security import events
from app.security.common import secure_mode, wants_json

UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def csrf_token() -> str:
    """Token of the current session (use in templates: {{ csrf_token() }})."""
    session = current_session()
    return session["csrf_token"] if session else ""


def check_csrf() -> bool:
    session = current_session()
    if not session:
        return False
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    return hmac.compare_digest(sent, session["csrf_token"])


def reject_csrf():
    user = current_user()
    events.log(user["id"] if user else None, "CSRF_REJECTED", None, "DENIED", f"{request.method} {request.path}")
    if wants_json():
        return jsonify(error="CSRF token missing or invalid"), 403
    return "CSRF token missing or invalid", 403


def csrf_protect(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if secure_mode() and request.method in UNSAFE_METHODS and not check_csrf():
            return reject_csrf()
        return view(*args, **kwargs)
    return wrapped
