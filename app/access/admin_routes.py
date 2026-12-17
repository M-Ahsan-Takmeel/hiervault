# OWNER: Ahsan (Backend layer)
# PURPOSE: admin console - users, departments, clearances, promotion caps, declassification.
# Rules (SECURE_MODE=1): an admin cannot read items above their own clearance (admin is a role, not a
# clearance override); only an 'officer' can declassify; nobody can change their OWN clearance or
# department; nobody can promote someone above their own level; an admin cannot touch accounts that
# hold a higher clearance than their own; only known roles are accepted.
import sqlite3

from flask import abort, jsonify, redirect, render_template, request, url_for

from app import db
from app.auth import current_user, login_required, role_required
from app.auth.passwords import hash_password
from app.auth.routes import MAX_PASSWORD_LEN, USERNAME_RE
from app.config import CLEARANCE, INTEGRITY, ROLES
from app.security import events
from app.security.common import secure_mode, wants_json
from app.security.csrf import csrf_protect
from app.vault.crypto import DecryptionError
from app.vault.service import declassify_item as reseal_declassified

from app.access import bp

MAX_CLEARANCE = max(CLEARANCE.values())
MAX_INTEGRITY = max(INTEGRITY.values())
MIN_PASSWORD_LEN = 8
# Roles an admin may hand out. 'officer' can declassify, so officer accounts are provisioned out of
# band (demo/seed.py), never from the web console.
ADMIN_GRANTABLE_ROLES = ("user", "admin")


def _body():
    if request.is_json:
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}
    return request.form


def _int(data, name, default, lo, hi):
    try:
        value = int(data.get(name, default))
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a whole number")
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}")
    return value


def _error(message, status):
    if wants_json():
        return jsonify(error=message), status
    return message, status


def _done(**payload):
    if wants_json():
        return jsonify(**(payload or {"ok": True}))
    return redirect(url_for("access.admin_home"))


def _department_exists(department_id) -> bool:
    return any(d["id"] == department_id for d in db.list_departments())


@bp.route("/admin")
@bp.route("/admin/")
@role_required("admin")
def admin_home():
    departments = db.list_departments()
    dept_names = {d["id"]: d["name"] for d in departments}
    users = []
    for u in db.list_users():
        u = dict(u)
        u["department_name"] = dept_names.get(u["department_id"], "-")
        users.append(u)
    return render_template("admin.html", users=users, departments=departments,
                           roles=ADMIN_GRANTABLE_ROLES if secure_mode() else ROLES)


@bp.route("/admin/users", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_create_user():
    actor = current_user()
    data = _body()
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")
    role = data.get("role") or "user"
    try:
        department_id = _int(data, "department_id", 0, 0, 10 ** 9)
        clearance = _int(data, "clearance", 0, 0, MAX_CLEARANCE if secure_mode() else 10 ** 6)
        integrity = _int(data, "integrity", 0, 0, MAX_INTEGRITY if secure_mode() else 10 ** 6)
    except ValueError as exc:
        return _error(str(exc), 400)

    def deny(reason, status=403):
        events.log(actor["id"], "ADMIN_CREATE_USER", None, "DENIED", reason)
        return _error(reason, status)

    if secure_mode():
        # Same rules as the login form, otherwise the new account could never sign in.
        if not USERNAME_RE.fullmatch(username):
            return _error("username must be 1-64 letters, digits or _ . @ -", 400)
        if not MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN:
            return _error(f"password must be {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} characters", 400)
        if role not in ROLES:
            return _error("unknown role", 400)
        if role not in ADMIN_GRANTABLE_ROLES:
            return deny("officer accounts cannot be created from the admin console")
        if not _department_exists(department_id):
            return _error("unknown department", 400)
        # Promotion cap: nobody can hand out more than they hold.
        if clearance > actor["clearance"]:
            return deny("cannot grant a clearance higher than your own")
        if integrity > actor["integrity"]:
            return deny("cannot grant an integrity level higher than your own")
        if db.get_user_by_username(username):
            return _error("username already taken", 409)
    elif not username or not password:
        return _error("username and password are required", 400)

    try:
        user_id = db.create_user(username, hash_password(password), department_id, clearance, integrity, role)
    except sqlite3.IntegrityError:
        return _error("username already taken", 409)
    events.log(actor["id"], "ADMIN_CREATE_USER", None, "OK", f"created {username}")
    return _done(id=user_id)


def _check_target(actor, user_id, action_name):
    """Secure-mode guards shared by the clearance / department changes. Returns (target, error_response)."""
    target = db.get_user_public(user_id)
    if target is None:
        return None, _error("no such user", 404)
    if target["id"] == actor["id"]:
        events.log(actor["id"], action_name, None, "DENIED", "cannot change your own account")
        return None, _error("you cannot change your own clearance or department", 403)
    if target["clearance"] > actor["clearance"]:
        events.log(actor["id"], action_name, None, "DENIED", f"user {user_id} outranks the admin")
        return None, _error("you cannot modify an account with a higher clearance than your own", 403)
    return target, None


@bp.route("/admin/users/<int:user_id>/clearance", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_change_clearance(user_id):
    actor = current_user()
    try:
        new_clearance = _int(_body(), "clearance", 0, 0, MAX_CLEARANCE if secure_mode() else 10 ** 6)
    except ValueError as exc:
        return _error(str(exc), 400)
    if secure_mode():
        _, err = _check_target(actor, user_id, "ADMIN_CHANGE_CLEARANCE")
        if err:
            return err
        if new_clearance > actor["clearance"]:
            events.log(actor["id"], "ADMIN_CHANGE_CLEARANCE", None, "DENIED", "above admin's own clearance")
            return _error("cannot grant a clearance higher than your own", 403)
    db.set_user_clearance(user_id, new_clearance)
    events.log(actor["id"], "ADMIN_CHANGE_CLEARANCE", None, "OK", f"user {user_id} -> {new_clearance}")
    return _done(ok=True)


@bp.route("/admin/users/<int:user_id>/department", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_change_department(user_id):
    actor = current_user()
    try:
        department_id = _int(_body(), "department_id", 0, 0, 10 ** 9)
    except ValueError as exc:
        return _error(str(exc), 400)
    if secure_mode():
        _, err = _check_target(actor, user_id, "ADMIN_CHANGE_DEPT")
        if err:
            return err
        if not _department_exists(department_id):
            return _error("unknown department", 400)
    db.set_user_department(user_id, department_id)
    events.log(actor["id"], "ADMIN_CHANGE_DEPT", None, "OK", f"user {user_id} -> dept {department_id}")
    return _done(ok=True)


@bp.route("/admin/departments", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_create_department():
    name = str(_body().get("name") or "").strip()[:100]
    if not name:
        return _error("name is required", 400)
    try:
        dept_id = db.create_department(name)
    except sqlite3.IntegrityError:
        return _error("department already exists", 409)
    return _done(id=dept_id)


@bp.route("/items/<int:item_id>/declassify", methods=["POST"])
@role_required("officer")
@csrf_protect
def declassify(item_id):
    from app.access.policy import check_access
    actor, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    data = _body()
    # The dashboard form (and docs/ahsan_backend_notes.md) calls the field `level`; the JSON API
    # and the docs/interfaces contract call it `classification`. Accept both, never fall back to 0.
    raw_level = data.get("classification", data.get("level"))
    if raw_level is None:
        return _error("classification is required", 400)
    try:
        new_classification = _int({"classification": raw_level}, "classification", 0, 0, MAX_CLEARANCE)
    except ValueError as exc:
        return _error(str(exc), 400)
    decision = check_access(actor, item, "declassify")
    if not decision.allowed or (secure_mode() and new_classification >= item["classification"]):
        reason = decision.reason if not decision.allowed else "declassify must lower the classification"
        events.log(actor["id"], "DECLASSIFY", item_id, "DENIED", reason)
        if wants_json():
            return jsonify(error=reason), 403
        return render_template("error.html", code=403,
                               message="Declassification denied."), 403
    try:
        # Re-seals the ciphertext: the classification is part of the encryption's associated data.
        reseal_declassified(item_id, new_classification)
    except DecryptionError:
        events.log(actor["id"], "DECLASSIFY", item_id, "FAIL", "decryption/integrity check failed")
        return _error("this item failed its integrity check and cannot be declassified", 500)
    events.log(actor["id"], "DECLASSIFY", item_id, "OK", f"-> {new_classification}")
    if wants_json():
        return jsonify(ok=True)
    return redirect(url_for("vault.view_item", item_id=item_id))
