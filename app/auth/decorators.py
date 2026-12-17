# OWNER: Amina (Security + Testing layer)
# PURPOSE: current_user(), @login_required, @role_required  (contract in docs/interfaces.md)
import functools

from flask import abort, g, jsonify, redirect, request, url_for

from app import db
from app.auth.sessions import SESSION_COOKIE, load_session
from app.security.common import wants_json

_USER_FIELDS = ("id", "username", "department_id", "clearance", "integrity", "role")


def _load() -> None:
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
    g._hv_user = {k: user.get(k) for k in _USER_FIELDS}   # never includes password_hash


def current_user():
    """User dict {id, username, department_id, clearance, integrity, role} or None."""
    _load()
    return g._hv_user


def current_session():
    """The session row (includes request_key and csrf_token) or None."""
    _load()
    return g._hv_session


def _unauthenticated():
    if wants_json():
        return jsonify(error="authentication required"), 401
    return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return _unauthenticated()
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """@role_required('admin')  or  @role_required('admin', 'officer')"""
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                return _unauthenticated()
            if user["role"] not in roles:
                if wants_json():
                    return jsonify(error="forbidden"), 403
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
