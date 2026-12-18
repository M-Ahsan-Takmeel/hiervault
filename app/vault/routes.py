# OWNER: Ahsan (Backend layer)
# PURPOSE: /dashboard, /items/... (create/view/edit/download), /items/search, and the
# API mirrors used for the replay-protection demo. Flow on every route:
#   login_required -> check_access -> (view: db.consume_view) -> service -> audit.log_event
# SECURE_MODE=0: check_access always allows (see policy.py), so an IDOR (editing the item id in
# the URL) or a Biba write-up succeeds; the search route below also switches to string-built SQL.
from flask import abort, flash, jsonify, redirect, render_template, request, url_for

from app import db
from app.access import policy
from app.access.policy import check_access
from app.config import CLEARANCE, INTEGRITY, ITEM_TYPES
from app.auth import current_user, login_required
from app.security import events
from app.security.common import secure_mode, wants_json
from app.security.csrf import csrf_protect
from app.security.replay import require_signed
from app.vault import bp
from app.vault.crypto import DecryptionError
import time
from app.vault.service import load_item_plaintext, save_item, update_item_content


def _deny(user, action, item_id, reason):
    uid = user["id"] if user else None
    if action == "create":
        # docs/interfaces.md has no CREATE_DENIED: a denied create is CREATE with result DENIED.
        events.log(uid, "CREATE", item_id, "DENIED", reason)
    else:
        events.log(uid, f"{action.upper()}_DENIED", item_id, "DENIED", reason)
    if wants_json():
        return jsonify(error=reason), 403
    # Never show the rule details (clearance, department...) to the user; they live in the audit log.
    return render_template("error.html", code=403,
                           message="Access denied. You do not have permission to do that."), 403


def _bad_request(message):
    if wants_json():
        return jsonify(error=message), 400
    return message, 400


def _create_error(data, message):
    if wants_json():
        return _bad_request(message)
    flash(message, "error")
    return render_template("item_new.html", form=data), 400


def _body():
    """Request fields from a JSON body or an HTML form (never None, so .get() is always safe)."""
    if request.is_json:
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}
    return request.form


def _int_field(data, name, default, highest, lowest=0):
    raw = data.get(name, default)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default          # an empty HTML form field means "not given"
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a whole number")
    if not lowest <= value <= highest:
        raise ValueError(f"{name} must be between {lowest} and {highest}")
    return value


def _department_name(department_id):
    row = db.query_one("SELECT name FROM departments WHERE id = ?", (department_id,))
    return row["name"] if row else "-"


@bp.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    rows = []
    # Listed with the UI-level rules in BOTH modes: in SECURE_MODE=0 this is the "UI-only" protection -
    # hidden from the list, but the URL still works (IDOR demo).
    for item in db.list_items():
        if policy.check_access(user, item, "view", ignore_mode=True).allowed:
            rows.append({
                "item": item,
                "can_edit": policy.check_access(user, item, "edit", ignore_mode=True).allowed,
                "can_declassify": policy.check_access(user, item, "declassify", ignore_mode=True).allowed,
                "can_revoke": policy.check_revoke(user, item).allowed,
            })
    stats = {
        "visible": len(rows),
        "owned": sum(1 for r in rows if r["item"]["owner_id"] == user["id"]),
        "views": sum((r["item"].get("views") or 0) for r in rows),
        "denied": db.query_one(
            "SELECT COUNT(*) AS n FROM audit_log WHERE user_id = ? AND result = 'DENIED'",
            (user["id"],))["n"],
    }
    activity = db.query_all(
        "SELECT a.id, a.ts, a.action, a.item_id, a.result, a.detail, i.title AS item_title "
        "FROM audit_log a LEFT JOIN items i ON i.id = a.item_id "
        "WHERE a.user_id = ? ORDER BY a.id DESC LIMIT 6", (user["id"],))
    return render_template("dashboard.html", rows=rows, stats=stats, activity=activity,
                           department_name=_department_name(user["department_id"]))


def _run_search(term):
    """(items, sql, sql_error). SECURE_MODE=1: parameterized + filtered by the access rules.
    SECURE_MODE=0: string-built SQL (second SQL-injection demo)."""
    user = current_user()
    if secure_mode():
        rows = db.search_items_safe(term)
        return [it for it in rows if check_access(user, it, "view").allowed], None, None
    sql = f"SELECT * FROM items WHERE revoked = 0 AND title LIKE '%{term}%' ORDER BY id"
    try:
        rows = db.search_items_vulnerable(term)
    except Exception as err:        # shown on purpose: the demo wants to see the SQL error
        return None, sql, str(err)
    return rows, sql, None


@bp.route("/items/search")
@bp.route("/search")
@login_required
def search():
    term = request.args.get("q", "")
    items, sql, sql_error = _run_search(term) if term else (None, None, None)
    if wants_json():
        return jsonify(items=items or [])
    return render_template("search.html", q=term, items=items, sql=sql, sql_error=sql_error)


@bp.route("/items/new", methods=["GET", "POST"])
@login_required
@csrf_protect
def create_item():
    user = current_user()
    # Public-level accounts are read-only in BOTH modes: an admin adds documents for them.
    if not policy.can_create_items(user):
        if request.method == "GET":
            return render_template("error.html", code=403,
                                   message="Public accounts cannot add documents. Ask an administrator to add the document for you."), 403
        return _deny(user, "create", None, "public-level accounts cannot create items; ask an admin to add documents")
    if request.method == "GET":
        return render_template("item_new.html", form={})
    data = _body()
    content = str(data.get("content") or "").encode()
    item_type = data.get("type") or "document"
    if item_type not in ITEM_TYPES:
        return _create_error(data, "type must be 'document' or 'secret'")
    try:
        classification = _int_field(data, "classification", user["clearance"], max(CLEARANCE.values()))
        integrity = _int_field(data, "integrity", user["integrity"], max(INTEGRITY.values()))
        view_cap = _int_field(data, "view_cap", None, 1000, 1)
        hours = _int_field(data, "expires_hours", None, 24 * 365, 1)
    except ValueError as exc:
        return _create_error(data, str(exc))
    meta = {
        "title": str(data.get("title") or "untitled")[:200],
        "type": item_type,
        "department_id": user["department_id"],
        "classification": classification,
        "integrity": integrity,
        "owner_id": user["id"],
        "view_cap": view_cap,
        "expires_at": int(time.time()) + hours * 3600 if hours else None,
    }
    # Ahsan's policy.check_create: own department, own clearance level, no Biba write-up.
    if secure_mode():
        decision = policy.check_create(user, meta)
        if not decision.allowed:
            return _deny(user, "create", None, decision.reason)
    item_id = save_item(meta, content)
    events.log(user["id"], "CREATE", item_id, "OK", meta["title"])
    return redirect(url_for("vault.view_item", item_id=item_id)) if not wants_json() else jsonify(id=item_id)


@bp.route("/items/<int:item_id>")
@login_required
def view_item(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    decision = check_access(user, item, "view")
    if not decision.allowed:
        return _deny(user, "view", item_id, decision.reason)
    if secure_mode() and not db.consume_view(item_id):
        return _deny(user, "view", item_id, "view cap reached for this item")
    try:
        content = load_item_plaintext(item_id)
    except DecryptionError:
        events.log(user["id"], "VIEW", item_id, "FAIL", "decryption/integrity check failed")
        return "This item failed its integrity check and cannot be displayed.", 500
    events.log(user["id"], "VIEW", item_id, "OK", "")
    if wants_json():
        return jsonify(id=item_id, title=item["title"], content=content.decode("utf-8", "replace"))
    return render_template("item_view.html", item=item, content=content.decode("utf-8", "replace"),
                           can_edit=policy.check_access(user, item, "edit", ignore_mode=True).allowed,
                           can_revoke=policy.check_revoke(user, item).allowed,
                           department_name=_department_name(item["department_id"]))


@bp.route("/items/<int:item_id>/edit", methods=["GET", "POST"])
@login_required
@csrf_protect
def edit_item(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    decision = check_access(user, item, "edit")
    if not decision.allowed:
        return _deny(user, "edit", item_id, decision.reason)
    if request.method == "GET":
        # The form never shows the current content, so editing cannot be used to read around the view cap.
        return render_template("item_edit.html", item=item)
    # Accept JSON as well as forms. (Before, a JSON edit read request.form, found nothing and silently
    # overwrote the item with EMPTY content.)
    content = str(_body().get("content") or "").encode()
    update_item_content(item_id, content)
    events.log(user["id"], "EDIT", item_id, "OK", "")
    return redirect(url_for("vault.view_item", item_id=item_id)) if not wants_json() else jsonify(ok=True)


@bp.route("/items/<int:item_id>/download")
@login_required
def download_item(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    decision = check_access(user, item, "download")
    if not decision.allowed:
        return _deny(user, "download", item_id, decision.reason)
    try:
        content = load_item_plaintext(item_id)
    except DecryptionError:
        events.log(user["id"], "DOWNLOAD", item_id, "FAIL", "decryption/integrity check failed")
        return "This item failed its integrity check and cannot be downloaded.", 500
    events.log(user["id"], "DOWNLOAD", item_id, "OK", "")
    from flask import Response
    safe_name = "".join(c for c in item["title"] if c.isalnum() or c in " ._-")[:80] or "item"
    return Response(content, mimetype="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{safe_name}.txt"'})


# ------------------------------------------------------------------ API mirrors (replay-protection demo)
@bp.route("/api/items/<int:item_id>")
@login_required
@require_signed
def api_item(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        return jsonify(error="not found"), 404
    decision = check_access(user, item, "view")
    if not decision.allowed:
        return _deny(user, "view", item_id, decision.reason)
    # The API is a second door to the same view: it must spend a view too, or view_cap is bypassable.
    if secure_mode() and not db.consume_view(item_id):
        return _deny(user, "view", item_id, "view cap reached for this item")
    try:
        content = load_item_plaintext(item_id)
    except DecryptionError:
        events.log(user["id"], "VIEW", item_id, "FAIL", "decryption/integrity check failed (API)")
        return jsonify(error="integrity check failed"), 500
    events.log(user["id"], "VIEW", item_id, "OK", "via API")
    return jsonify(id=item_id, title=item["title"], content=content.decode("utf-8", "replace"))


@bp.route("/api/items/<int:item_id>/download")
@login_required
@require_signed
def api_download(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        return jsonify(error="not found"), 404
    decision = check_access(user, item, "download")
    if not decision.allowed:
        return _deny(user, "download", item_id, decision.reason)
    try:
        content = load_item_plaintext(item_id)
    except DecryptionError:
        events.log(user["id"], "DOWNLOAD", item_id, "FAIL", "decryption/integrity check failed (API)")
        return jsonify(error="integrity check failed"), 500
    events.log(user["id"], "DOWNLOAD", item_id, "OK", "via API")
    return jsonify(id=item_id, content=content.decode("utf-8", "replace"))


@bp.route("/items/<int:item_id>/revoke", methods=["POST"])
@login_required
@csrf_protect
def revoke_item(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    if secure_mode():
        decision = policy.check_revoke(user, item)
        if not decision.allowed:
            return _deny(user, "edit", item_id, "revoke: " + decision.reason)
    db.revoke_item(item_id)
    events.log(user["id"], "EDIT", item_id, "OK", "revoked")
    if wants_json():
        return jsonify(ok=True)
    flash(f"Item #{item_id} revoked.", "ok")
    return redirect(url_for("vault.dashboard"))
