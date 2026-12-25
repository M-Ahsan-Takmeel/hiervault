# OWNER: Ahsan (Backend, access control & encryption)
"""Vault routes: /dashboard, /items/... (create/view/edit/download), /search and the
HMAC-protected /api/... mirrors used by the replay-protection demo.

Request flow on every delivery route:
    login_required -> check_access -> verify content -> claim view -> audit -> respond

SECURE_MODE=0 (intentionally vulnerable classroom demo):
    check_access always allows (see app/access.py), so changing an item id in the URL (IDOR)
    or a Biba write-up succeeds. Search also switches to string-built SQL (A03).
"""
import time
from io import BytesIO

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, send_file, url_for

from app import db
from app.access import can_create_items, check_access, check_create, check_revoke
from app.auth import current_user, login_required
from app.config import CLEARANCE, INTEGRITY, ITEM_TYPES
from app.crypto import DecryptionError, ItemChanged, load_item_plaintext, save_item, update_item_content
from app.security import body_fields, csrf_protect, log_security_event, require_signed, secure_mode, wants_json, whole_number

bp = Blueprint("vault", __name__)


# ---------------------------------------------------------------- response helpers
def deny_access(user, action, item_id, reason):
    """Audit a denied action and return a 403; API clients get the reason, HTML a generic message."""
    user_id = user["id"] if user else None
    if action == "create":
        # docs/interfaces.md has no CREATE_DENIED: a denied create is CREATE with result DENIED.
        log_security_event(user_id, "CREATE", item_id, "DENIED", reason)
    else:
        log_security_event(user_id, f"{action.upper()}_DENIED", item_id, "DENIED", reason)
    if wants_json():
        return jsonify(error=reason), 403
    # Never show the rule details (clearance, department...) to the user; they live in the audit log.
    return render_template("error.html", code=403,
                           message="Access denied. You do not have permission to do that."), 403


def error_response(message, status=400):
    if wants_json():
        return jsonify(error=message), status
    return render_template("error.html", code=status, message=message), status


def create_error_response(data, message):
    if wants_json():
        return error_response(message)
    flash(message, "error")
    return render_template("item_new.html", form=data), 400


def parse_int_field(data, name, default, highest, lowest=0):
    raw = data.get(name, default)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default          # an empty HTML form field means "not given"
    return whole_number(raw, name, lowest, highest)


def department_name_for(department_id):
    row = db.query_one("SELECT name FROM departments WHERE id = ?", (department_id,))
    return row["name"] if row else "-"


# ---------------------------------------------------------------- dashboard
@bp.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    rows = []
    # Listed with the UI-level rules in BOTH modes: in SECURE_MODE=0 this is the "UI-only" protection -
    # hidden from the list, but the URL still works (IDOR demo).
    for item in db.list_items():
        if check_access(user, item, "view", ignore_mode=True).allowed:
            rows.append({
                "item": item,
                "can_edit": check_access(user, item, "edit", ignore_mode=True).allowed,
                "can_declassify": check_access(user, item, "declassify", ignore_mode=True).allowed,
                "can_revoke": check_revoke(user, item).allowed,
            })
    stats = {
        "visible": len(rows),
        "owned": sum(1 for row in rows if row["item"]["owner_id"] == user["id"]),
        "views": sum((row["item"].get("views") or 0) for row in rows),
        "denied": db.query_one(
            "SELECT COUNT(*) AS n FROM audit_log WHERE user_id = ? AND result = 'DENIED'",
            (user["id"],))["n"],
    }
    # Audit detail can contain denial reasons and historical titles. Resolve
    # titles only from the current authorized list, even for past successes.
    visible_titles = {row["item"]["id"]: row["item"]["title"] for row in rows}
    activity = db.query_all(
        "SELECT ts, action, item_id, result FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 6",
        (user["id"],))
    return render_template("dashboard.html", rows=rows, stats=stats, activity=activity,
                           visible_titles=visible_titles,
                           department_name=department_name_for(user["department_id"]))


# ---------------------------------------------------------------- search
def run_search_by_mode(term):
    """Return (items, sql, sql_error).

    SECURE_MODE=1: parameterized query, then filtered by the access rules.
    SECURE_MODE=0: string-built SQL (the second SQL-injection demo).
    """
    user = current_user()
    if secure_mode():
        rows = db.search_items_safe(term)
        return [item for item in rows if check_access(user, item, "view").allowed], None, None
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
    items, sql, sql_error = run_search_by_mode(term) if term else (None, None, None)
    if wants_json():
        return jsonify(items=items or [])
    return render_template("search.html", q=term, items=items, sql=sql, sql_error=sql_error)


# ---------------------------------------------------------------- create
@bp.route("/items/new", methods=["GET", "POST"])
@login_required
@csrf_protect
def create_item():
    user = current_user()
    # Public-level accounts are read-only in BOTH modes: an admin adds documents for them.
    if not can_create_items(user):
        if request.method == "GET":
            return render_template("error.html", code=403,
                                   message="Public accounts cannot add documents. Ask an administrator to add the document for you."), 403
        return deny_access(user, "create", None,
                           "public-level accounts cannot create items; ask an admin to add documents")
    if request.method == "GET":
        return render_template("item_new.html", form={})
    data = body_fields()
    if not all(isinstance(data.get(key, ""), str) for key in ("content", "title", "type")):
        return error_response("Title, content and type must be text.")
    content = data.get("content", "").encode()
    item_type = data.get("type") or "document"
    if item_type not in ITEM_TYPES:
        return create_error_response(data, "type must be 'document' or 'secret'")
    try:
        classification = parse_int_field(data, "classification", user["clearance"], max(CLEARANCE.values()))
        integrity = parse_int_field(data, "integrity", user["integrity"], max(INTEGRITY.values()))
        view_cap = parse_int_field(data, "view_cap", None, 1000, 1)
        hours = parse_int_field(data, "expires_hours", None, 24 * 365, 1)
    except ValueError as exc:
        return create_error_response(data, str(exc))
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
    # Access rules for a new item: own department, own clearance level, no Biba write-up.
    if secure_mode():
        decision = check_create(user, meta)
        if not decision.allowed:
            return deny_access(user, "create", None, decision.reason)
    item_id = save_item(meta, content)
    log_security_event(user["id"], "CREATE", item_id, "OK", meta["title"])
    if wants_json():
        return jsonify(id=item_id)
    flash("Item saved.", "ok")
    return redirect(url_for("vault.view_item", item_id=item_id))


# ---------------------------------------------------------------- read / download / API mirrors
@bp.route("/items/<int:item_id>")
@login_required
def view_item(item_id):
    return serve_authorized_item(item_id, "view")


def serve_authorized_item(item_id, action, *, api=False):
    """Shared delivery path for views, downloads and the signed API routes.

    Every delivery route enforces the same permission check and view budget.
    """
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        if api:
            return jsonify(error="not found"), 404
        abort(404)
    decision = check_access(user, item, action)
    if not decision.allowed:
        return deny_access(user, action, item_id, decision.reason)
    # Verify the authentication tag first. A corrupt record must never cost
    # the user a view. No plaintext leaves this function until the claim wins.
    try:
        content = load_item_plaintext(item_id)
    except DecryptionError:
        log_security_event(user["id"], action.upper(), item_id, "FAIL", "decryption/integrity check failed")
        return error_response("Item integrity check failed. Contact an administrator.", 500)
    if secure_mode():
        if not db.consume_view(item_id):
            return deny_access(user, action, item_id, "view cap reached or item unavailable")
        item["views"] += 1
    log_security_event(user["id"], action.upper(), item_id, "OK", "via API" if api else "")
    if action == "download":
        if api:
            return jsonify(id=item_id, content=content.decode("utf-8", "replace"))
        # Werkzeug encodes Unicode filenames safely in Content-Disposition.
        name = "".join(ch for ch in item["title"] if ch.isalnum() or ch in " ._-")[:80] or "item"
        return send_file(BytesIO(content), mimetype="application/octet-stream",
                         as_attachment=True, download_name=f"{name}.txt", conditional=False)
    text = content.decode("utf-8", "replace")
    if wants_json():
        return jsonify(id=item_id, title=item["title"], content=text)
    return render_template("item_view.html", item=item, content=text,
                           can_edit=check_access(user, item, "edit", ignore_mode=True).allowed,
                           can_revoke=check_revoke(user, item).allowed,
                           department_name=department_name_for(item["department_id"]))


@bp.route("/items/<int:item_id>/download")
@login_required
def download_item(item_id):
    return serve_authorized_item(item_id, "download")


# ---------------------------------------------------------------- edit / revoke
@bp.route("/items/<int:item_id>/edit", methods=["GET", "POST"])
@login_required
@csrf_protect
def edit_item(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    decision = check_access(user, item, "edit")
    if not decision.allowed:
        return deny_access(user, "edit", item_id, decision.reason)
    if request.method == "GET":
        # The form never shows the current content, so editing cannot be used to read around the view cap.
        return render_template("item_edit.html", item=item)
    content = body_fields().get("content")
    if not isinstance(content, str):
        return error_response("Provide replacement text. The item was left unchanged.")
    try:
        update_item_content(item_id, content.encode(), expected=item)
    except ItemChanged:
        return error_response("Item permissions changed. Reload before editing.", 409)
    log_security_event(user["id"], "EDIT", item_id, "OK", "")
    if wants_json():
        return jsonify(ok=True)
    flash("Item updated.", "ok")
    return redirect(url_for("vault.view_item", item_id=item_id))


@bp.route("/items/<int:item_id>/revoke", methods=["POST"])
@login_required
@csrf_protect
def revoke_item(item_id):
    user, item = current_user(), db.get_item(item_id)
    if item is None:
        abort(404)
    if secure_mode():
        decision = check_revoke(user, item)
        if not decision.allowed:
            return deny_access(user, "edit", item_id, "revoke: " + decision.reason)
    db.revoke_item(item_id)
    log_security_event(user["id"], "EDIT", item_id, "OK", "revoked")
    if wants_json():
        return jsonify(ok=True)
    flash(f"Item #{item_id} revoked.", "ok")
    return redirect(url_for("vault.dashboard"))


# ---------------------------------------------------------------- API mirrors (replay-protection demo)
@bp.route("/api/items/<int:item_id>")
@login_required
@require_signed
def api_item(item_id):
    return serve_authorized_item(item_id, "view", api=True)


@bp.route("/api/items/<int:item_id>/download")
@login_required
@require_signed
def api_download(item_id):
    return serve_authorized_item(item_id, "download", api=True)
