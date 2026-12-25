# OWNER: Ahsan (Backend, access control & encryption)
"""Access-control policy plus the admin console.

Every allow/deny decision in HierVault is made by the policy functions below.

Model: Bell-LaPadula (confidentiality) + department compartments + Biba (integrity).
  * clearance / classification : 0 Public .. 3 Secret   (confidentiality scale)
  * integrity (user and item)  : 0 Low .. 2 High        (separate integrity scale)

check_access() is a PURE check: it does not log and does not consume a view.
The route does: login_required -> check_access -> consume_view -> crypto service -> audit log.
The first rule that fails denies, and its text becomes the reason (stored in the audit log; HTML
pages show only a generic "Access denied", while the JSON API/demo returns the reason).
ignore_mode=True applies the rules even in SECURE_MODE=0 so the dashboard list stays filtered.

Admin console rules (SECURE_MODE=1): an admin cannot read items above their own clearance (admin is
a role, not a clearance override); only an 'officer' can declassify; nobody can change their own
clearance or department; nobody can promote someone above their own level; an admin cannot touch
accounts that hold a higher clearance than their own; only known roles are accepted.
"""
import sqlite3
import time
from dataclasses import dataclass

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, url_for

from app import db, security
from app.auth import MAX_PASSWORD_LEN, USERNAME_RE, current_user, hash_password, role_required
from app.config import CLEARANCE, INTEGRITY, ITEM_TYPES, ROLES
from app.crypto import DecryptionError, ItemChanged, declassify_item
from app.security import body_fields, csrf_protect, secure_mode, wants_json, whole_number

bp = Blueprint("access", __name__)

ACTIONS = ("view", "edit", "download", "declassify")


# ---------------------------------------------------------------- decisions
@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

    def __bool__(self):
        # Fail safe: `if check_access(...)` means "if allowed", never "if a Decision object exists".
        return self.allowed


def _deny(reason):
    return Decision(False, reason)


def _allow(reason="allowed"):
    return Decision(True, reason)


def _now():
    return time.time()


def _has_grant(user_id, item_id):
    """An explicit need-to-know exception: a row in `grants`."""
    return db.query_one("SELECT 1 AS ok FROM grants WHERE user_id=? AND item_id=?",
                        (user_id, item_id)) is not None


# ---------------------------------------------------------------- items
def check_access(user, item, action, ignore_mode=False):
    """Decide whether `user` may do `action` ('view'|'edit'|'download'|'declassify') on `item`.

    Pure check: does not log and does not consume a view.
    ignore_mode=True applies the real rules even in SECURE_MODE=0. The dashboard uses it to
    keep its list filtered in both modes ("UI-only protection" weakness in the demo), while a
    direct URL still bypasses the check in vulnerable mode.
    """
    if not secure_mode() and not ignore_mode:
        # SECURE_MODE=0 (intentionally vulnerable): no checks at all - the IDOR / Biba demos rely on it.
        # Contract: docs/interfaces.md.
        return _allow()
    if not user:
        return _deny("no valid session (not authenticated)")
    if not item:
        return _deny("item not found")
    if action not in ACTIONS:
        return _deny("unknown action: %s" % action)

    # Only officers declassify. Checked first because it is the cheapest, clearest reason.
    if action == "declassify" and user["role"] != "officer":
        return _deny("only an officer can declassify")

    # 1. No read-up (Bell-LaPadula simple security property).
    #    There is no admin bypass: an admin is limited by their own clearance like anyone else.
    if user["clearance"] < item["classification"]:
        return _deny("no read-up: clearance %d < classification %d" % (
            user["clearance"], item["classification"]))

    # 2. Need-to-know: same department, or an explicit grant.
    if user["department_id"] != item["department_id"] and not _has_grant(user["id"], item["id"]):
        return _deny("need-to-know: user department %s != item department %s"
                     % (user["department_id"], item["department_id"]))

    # 3. Item policies.
    if item.get("revoked"):
        return _deny("item is revoked")
    expires_at = item.get("expires_at")
    if expires_at and _now() > expires_at:
        return _deny("item has expired")
    if action in ("view", "download"):
        cap = item.get("view_cap")           # None = unlimited
        if cap is not None and item.get("views", 0) >= cap:
            return _deny("view cap reached (%d of %d)" % (item.get("views", 0), cap))

    # 4 and 5. Writes only.
    if action == "edit":
        # Equality on both scales alone would allow a Public user to replace
        # the shared Public notice. Read-only is an additional account rule.
        if user["clearance"] == CLEARANCE["PUBLIC"]:
            return _deny("public accounts are read-only")
        # No write-down (Bell-LaPadula *-property): cannot put content into a lower-classified item.
        if item["classification"] < user["clearance"]:
            return _deny("no write-down: classification %d < clearance %d" % (
                item["classification"], user["clearance"]))
        # No write-up (Biba): cannot modify an item more trusted than you.
        if user["integrity"] < item["integrity"]:
            return _deny("no write-up (Biba): integrity %d < item integrity %d" % (
                user["integrity"], item["integrity"]))

    if action == "declassify" and item["classification"] <= CLEARANCE["PUBLIC"]:
        return _deny("item is already Public")

    return _allow()


def check_declassify_target(item, new_level):
    """The level an officer wants to lower an item to must be real and strictly below the current one."""
    if new_level not in CLEARANCE.values():
        return _deny("invalid classification level")
    if new_level >= item["classification"]:
        return _deny("declassification must lower the classification (%d -> %d)" % (
            item["classification"], new_level))
    return _allow()


def can_create_items(user):
    """Public-level accounts are read-only: an administrator adds documents for them."""
    return bool(user) and user["clearance"] > CLEARANCE["PUBLIC"]


def check_create(user, meta):
    """Rules for a NEW item. `meta` has type, department_id, classification, integrity, view_cap."""
    if not user:
        return _deny("not authenticated")
    if not can_create_items(user):
        return _deny("public-level accounts cannot create items; ask an admin to add documents")
    if meta.get("type") not in ITEM_TYPES:
        return _deny("invalid item type")
    if meta.get("department_id") != user["department_id"]:
        return _deny("need-to-know: cannot create items in another department")
    # Equal only: lower would be a write-down, higher a blind write-up the creator could never read back.
    if meta.get("classification") != user["clearance"]:
        return _deny("items must be created at your own clearance level (%d), got %s"
                     % (user["clearance"], meta.get("classification")))
    if meta.get("integrity") not in INTEGRITY.values():
        return _deny("invalid integrity level")
    if meta["integrity"] > user["integrity"]:
        return _deny("no write-up (Biba): cannot create an item above your integrity %d" % user["integrity"])
    cap = meta.get("view_cap")
    if cap is not None and cap < 1:
        return _deny("view cap must be at least 1")
    return _allow()


def check_revoke(user, item):
    """Revoking is allowed to the item's owner or an officer, who must also be able to read the item."""
    if not user:
        return _deny("not authenticated")
    if user["clearance"] == CLEARANCE["PUBLIC"]:
        return _deny("public accounts are read-only")
    if user["role"] != "officer" and user["id"] != item["owner_id"]:
        return _deny("only the owner or an officer can revoke")
    if user["clearance"] < item["classification"]:
        return _deny("no read-up: clearance %d < classification %d" % (
            user["clearance"], item["classification"]))
    if user["department_id"] != item["department_id"] and not _has_grant(user["id"], item["id"]):
        return _deny("need-to-know: user department %s != item department %s"
                     % (user["department_id"], item["department_id"]))
    return _allow()


# ---------------------------------------------------------------- admin console policy
def _check_admin(actor):
    if not actor or actor["role"] != "admin":
        return _deny("admin role required")
    return None


def check_admin_create_user(actor, clearance, integrity, role):
    """An admin can create users only up to their own levels (no creating a Secret user as a Confidential admin)."""
    bad = _check_admin(actor)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if clearance not in CLEARANCE.values():
        return _deny("invalid clearance")
    if integrity not in INTEGRITY.values():
        return _deny("invalid integrity")
    if role not in ROLES:
        return _deny("invalid role")
    if clearance > actor["clearance"]:
        return _deny("promotion cap: clearance %d > your clearance %d" % (clearance, actor["clearance"]))
    if integrity > actor["integrity"]:
        return _deny("promotion cap: integrity %d > your integrity %d" % (integrity, actor["integrity"]))
    return _allow()


def _check_can_manage(actor, target):
    bad = _check_admin(actor)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if not target:
        return _deny("user not found")
    if target["id"] == actor["id"]:
        return _deny("cannot change your own clearance or department")
    if target["clearance"] > actor["clearance"]:
        return _deny("cannot manage a user above your clearance")
    return None


def check_admin_change_clearance(actor, target, new_clearance):
    bad = _check_can_manage(actor, target)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if new_clearance not in CLEARANCE.values():
        return _deny("invalid clearance")
    if new_clearance > actor["clearance"]:
        return _deny("promotion cap: clearance %d > your clearance %d" % (new_clearance, actor["clearance"]))
    return _allow()


def check_admin_change_department(actor, target, new_department_id):
    bad = _check_can_manage(actor, target)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if new_department_id is None:
        return _deny("invalid department")
    return _allow()


# ---------------------------------------------------------------- admin console routes
MAX_CLEARANCE = max(CLEARANCE.values())
MAX_INTEGRITY = max(INTEGRITY.values())
MIN_PASSWORD_LEN = 8
# Roles an admin may hand out. 'officer' can declassify, so officer accounts are provisioned out of
# band (demo/seed.py), never from the web console.
ADMIN_GRANTABLE_ROLES = ("user", "admin")


def parse_int_field(data, name, default, low, high):
    return whole_number(data.get(name, default), name, low, high)


def admin_error_response(message, status):
    if wants_json():
        return jsonify(error=message), status
    return render_template("error.html", code=status, message=message), status


def finish_admin_request(message, **payload):
    if wants_json():
        return jsonify(**(payload or {"ok": True}))
    flash(message, "ok")
    return redirect(url_for("access.admin_home"))


def department_exists(department_id) -> bool:
    return any(dept["id"] == department_id for dept in db.list_departments())


@bp.route("/admin")
@bp.route("/admin/")
@role_required("admin")
def admin_home():
    departments = db.list_departments()
    department_names = {dept["id"]: dept["name"] for dept in departments}
    users = []
    for user_row in db.list_users():
        user_row = dict(user_row)
        user_row["department_name"] = department_names.get(user_row["department_id"], "-")
        users.append(user_row)
    return render_template("admin.html", users=users, departments=departments,
                           roles=ADMIN_GRANTABLE_ROLES if secure_mode() else ROLES)


@bp.route("/admin/users", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_create_user():
    actor = current_user()
    data = body_fields()
    # Never coerce a JSON array or object into an account name or password.
    if not all(isinstance(data.get(key, ""), str) for key in ("username", "password", "role")):
        return admin_error_response("Username, password and role must be text.", 400)
    username = data.get("username", "").strip()
    password = data.get("password", "")
    role = data.get("role") or "user"
    try:
        department_id = parse_int_field(data, "department_id", 0, 0, 10 ** 9)
        clearance = parse_int_field(data, "clearance", 0, 0,
                                    MAX_CLEARANCE if secure_mode() else 10 ** 6)
        integrity = parse_int_field(data, "integrity", 0, 0,
                                    MAX_INTEGRITY if secure_mode() else 10 ** 6)
    except ValueError as exc:
        return admin_error_response(str(exc), 400)

    def deny(reason, status=403):
        security.log_security_event(actor["id"], "ADMIN_CREATE_USER", None, "DENIED", reason)
        return admin_error_response(reason, status)

    if secure_mode():
        # Same rules as the login form, otherwise the new account could never sign in.
        if not USERNAME_RE.fullmatch(username):
            return admin_error_response("username must be 1-64 letters, digits or _ . @ -", 400)
        if not MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN:
            return admin_error_response(
                f"password must be {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} characters", 400)
        if role not in ROLES:
            return admin_error_response("unknown role", 400)
        if role not in ADMIN_GRANTABLE_ROLES:
            return deny("officer accounts cannot be created from the admin console")
        if not department_exists(department_id):
            return admin_error_response("unknown department", 400)
        # Promotion cap: nobody can hand out more than they hold.
        if clearance > actor["clearance"]:
            return deny("cannot grant a clearance higher than your own")
        if integrity > actor["integrity"]:
            return deny("cannot grant an integrity level higher than your own")
        if db.get_user_by_username(username):
            return admin_error_response("username already taken", 409)
    elif not username or not password:
        return admin_error_response("username and password are required", 400)

    try:
        user_id = db.create_user(username, hash_password(password), department_id,
                                 clearance, integrity, role)
    except sqlite3.IntegrityError:
        return admin_error_response("username already taken", 409)
    security.log_security_event(actor["id"], "ADMIN_CREATE_USER", None, "OK", f"created {username}")
    return finish_admin_request("User created.", id=user_id)


def check_admin_target(actor, user_id, action_name):
    """Secure-mode guards shared by clearance/department changes. Returns (target, error_response)."""
    target = db.get_user_public(user_id)
    if target is None:
        return None, admin_error_response("no such user", 404)
    if target["id"] == actor["id"]:
        security.log_security_event(actor["id"], action_name, None, "DENIED",
                                    "cannot change your own account")
        return None, admin_error_response("you cannot change your own clearance or department", 403)
    if target["clearance"] > actor["clearance"]:
        security.log_security_event(actor["id"], action_name, None, "DENIED",
                                    f"user {user_id} outranks the admin")
        return None, admin_error_response(
            "you cannot modify an account with a higher clearance than your own", 403)
    return target, None


@bp.route("/admin/users/<int:user_id>/clearance", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_change_clearance(user_id):
    actor = current_user()
    try:
        # Zero means Public. A missing field must never silently demote a user.
        new_clearance = parse_int_field(body_fields(), "clearance", None, 0,
                                        MAX_CLEARANCE if secure_mode() else 10 ** 6)
    except ValueError as exc:
        return admin_error_response(str(exc), 400)
    if secure_mode():
        _, error_response = check_admin_target(actor, user_id, "ADMIN_CHANGE_CLEARANCE")
        if error_response:
            return error_response
        if new_clearance > actor["clearance"]:
            security.log_security_event(actor["id"], "ADMIN_CHANGE_CLEARANCE", None, "DENIED",
                                        "above admin's own clearance")
            return admin_error_response("cannot grant a clearance higher than your own", 403)
    db.set_user_clearance(user_id, new_clearance)
    security.log_security_event(actor["id"], "ADMIN_CHANGE_CLEARANCE", None, "OK",
                                f"user {user_id} -> {new_clearance}")
    return finish_admin_request("Clearance updated.", ok=True)


@bp.route("/admin/users/<int:user_id>/department", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_change_department(user_id):
    actor = current_user()
    try:
        department_id = parse_int_field(body_fields(), "department_id", None, 0, 10 ** 9)
    except ValueError as exc:
        return admin_error_response(str(exc), 400)
    if secure_mode():
        _, error_response = check_admin_target(actor, user_id, "ADMIN_CHANGE_DEPT")
        if error_response:
            return error_response
        if not department_exists(department_id):
            return admin_error_response("unknown department", 400)
    db.set_user_department(user_id, department_id)
    security.log_security_event(actor["id"], "ADMIN_CHANGE_DEPT", None, "OK",
                                f"user {user_id} -> dept {department_id}")
    return finish_admin_request("Department updated.", ok=True)


@bp.route("/admin/departments", methods=["POST"])
@role_required("admin")
@csrf_protect
def admin_create_department():
    name = body_fields().get("name")
    if not isinstance(name, str) or len(name.strip()) > 100:
        return admin_error_response("Enter a department name of up to 100 characters.", 400)
    name = name.strip()
    if not name:
        return admin_error_response("name is required", 400)
    try:
        department_id = db.create_department(name)
    except sqlite3.IntegrityError:
        return admin_error_response("department already exists", 409)
    return finish_admin_request("Department created.", id=department_id)


@bp.route("/items/<int:item_id>/declassify", methods=["POST"])
@role_required("officer")
@csrf_protect
def declassify(item_id):
    actor, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    data = body_fields()
    # The dashboard form (and docs/ahsan_backend_notes.md) calls the field `level`; the JSON API
    # and the docs/interfaces contract call it `classification`. Accept both, never fall back to 0.
    raw_level = data.get("classification", data.get("level"))
    if raw_level is None:
        return admin_error_response("classification is required", 400)
    try:
        new_classification = parse_int_field(
            {"classification": raw_level}, "classification", 0, 0, MAX_CLEARANCE)
    except ValueError as exc:
        return admin_error_response(str(exc), 400)
    decision = check_access(actor, item, "declassify")
    if not decision.allowed or (secure_mode() and new_classification >= item["classification"]):
        reason = decision.reason if not decision.allowed else "declassify must lower the classification"
        security.log_security_event(actor["id"], "DECLASSIFY", item_id, "DENIED", reason)
        if wants_json():
            return jsonify(error=reason), 403
        return render_template("error.html", code=403,
                               message="Declassification denied."), 403
    try:
        # Re-seals the ciphertext: the classification is part of the encryption's associated data.
        declassify_item(item_id, new_classification, expected=item)
    except ItemChanged:
        return admin_error_response("Item permissions changed. Reload before declassifying.", 409)
    except DecryptionError:
        security.log_security_event(actor["id"], "DECLASSIFY", item_id, "FAIL",
                                    "decryption/integrity check failed")
        return admin_error_response(
            "this item failed its integrity check and cannot be declassified", 500)
    security.log_security_event(actor["id"], "DECLASSIFY", item_id, "OK", f"-> {new_classification}")
    if wants_json():
        return jsonify(ok=True)
    flash("Item declassified.", "ok")
    return redirect(url_for("vault.view_item", item_id=item_id))
