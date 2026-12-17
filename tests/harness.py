# OWNER: Amina (Security + Testing layer)
# TEST SCAFFOLDING ONLY. A mock app that wires Amina's real auth/security code to FAKE vault routes
# (written by Ahsan in the real project) so the tests and the attack scripts can run today.
import hashlib
import pathlib
import threading

from flask import Flask, jsonify, render_template_string, request
from werkzeug.serving import make_server

from app import auth, db
from app.auth import current_user, login_required, role_required
from app.auth.passwords import hash_password
from app.security.replay import require_signed

ROOT = pathlib.Path(__file__).resolve().parent.parent
PASSWORD = "Demo@12345"


# ---- fake storage: plaintext in vulnerable mode, "encrypted + tagged" in secure mode
def _encode(content: bytes, secure: bool) -> bytes:
    if not secure:
        return content
    body = bytes(b ^ 0x5A for b in content)
    return hashlib.sha256(body).digest()[:8] + body


def _decode(stored: bytes, secure: bool):
    if not secure:
        return stored.decode("utf-8", "replace")
    tag, body = stored[:8], stored[8:]
    if hashlib.sha256(body).digest()[:8] != tag:
        return None
    return bytes(b ^ 0x5A for b in body).decode("utf-8", "replace")


def _chain_tag(prev, row):
    material = "|".join(str(x) for x in (prev, row["ts"], row["user_id"], row["action"],
                                         row["item_id"], row["result"], row["detail"]))
    return hashlib.sha256(material.encode()).hexdigest()


def create_test_app(secure: bool):
    flask_app = Flask(__name__, template_folder=str(ROOT / "app" / "templates"))
    flask_app.config.update(SECURE_MODE=secure, TESTING=True)
    flask_app.register_blueprint(auth.bp)

    @flask_app.route("/dashboard")
    @login_required
    def dashboard():
        return "dashboard of " + current_user()["username"]

    @flask_app.route("/admin-only")
    @role_required("admin")
    def admin_only():
        return "admin ok"

    @flask_app.route("/form", methods=["POST"])
    @login_required
    def form():
        return "posted"

    @flask_app.route("/form-page")
    @login_required
    def form_page():
        return render_template_string("{{ csrf_token() }}")

    @flask_app.route("/api/items/<int:item_id>")
    @require_signed
    def api_item(item_id):
        return jsonify(id=item_id, secret="TOP-SECRET-CONTENT")

    @flask_app.route("/api/echo", methods=["POST"])
    @require_signed
    def api_echo():
        return jsonify(length=len(request.get_data()))

    @flask_app.route("/items/<int:item_id>")
    @login_required
    def item_view(item_id):
        user, row = current_user(), db.get_item(item_id)
        if not row:
            return "not found", 404
        if secure and user["clearance"] < row["classification"]:
            return "access denied", 403
        content = _decode(row["ciphertext"], secure)
        if content is None:
            return "integrity check failed", 500
        return f"<h1>{row['title']}</h1><pre>{content}</pre>"

    @flask_app.route("/items/<int:item_id>/edit", methods=["POST"])
    @login_required
    def item_edit(item_id):
        user, row = current_user(), db.get_item(item_id)
        if not row:
            return "not found", 404
        if secure and (user["integrity"] < row["integrity"] or user["clearance"] < row["classification"]):
            return "access denied", 403
        content = (request.form.get("content") or "").encode()
        db.execute("UPDATE items SET ciphertext = ? WHERE id = ?", (_encode(content, secure), item_id))
        return "saved"

    @flask_app.route("/audit/verify")
    @role_required("admin")
    def audit_verify():
        rows = [dict(r) for r in db.query_all("SELECT * FROM audit_log ORDER BY id")]
        if not secure:
            return jsonify(ok=True, first_broken_id=None, checked=len(rows))
        prev = "GENESIS"
        for row in rows:
            if row["prev_hash"] != prev or row["tag"] != _chain_tag(prev, row):
                return jsonify(ok=False, first_broken_id=row["id"], checked=len(rows))
            prev = row["tag"]
        return jsonify(ok=True, first_broken_id=None, checked=len(rows))

    return flask_app


def seed(flask_app):
    """Creates the standard demo accounts and items described in docs/interfaces.md."""
    secure = flask_app.config["SECURE_MODE"]
    with flask_app.app_context():
        fin = db.execute("INSERT INTO departments(name) VALUES ('Finance')")
        intel = db.execute("INSERT INTO departments(name) VALUES ('Intelligence')")
        adm = db.execute("INSERT INTO departments(name) VALUES ('Administration')")
        pw = hash_password(PASSWORD)
        # username, dept, clearance, integrity, role
        for name, dept, cl, integ, role in [
            ("admin", adm, 1, 1, "admin"),
            ("low_user", fin, 0, 0, "user"),
            ("mid_user", fin, 2, 1, "user"),
            ("secret_user", intel, 3, 2, "user"),
            ("officer", intel, 3, 2, "officer"),
        ]:
            db.create_user(name, pw, dept, cl, integ, role)
        # title, type, dept, classification, integrity, owner, content
        for title, typ, dept, cl, integ, content in [
            ("Public notice", "document", fin, 0, 1, b"Office closed on Friday."),
            ("Master API key", "secret", intel, 3, 2, b"sk-live-TOP-SECRET-9f8e7d6c"),
            ("Official directive", "document", fin, 0, 2, b"Directive 7: original wording."),
        ]:
            db.execute(
                "INSERT INTO items(title,type,department_id,classification,integrity,owner_id,ciphertext)"
                " VALUES (?,?,?,?,?,?,?)", (title, typ, dept, cl, integ, 1, _encode(content, secure)))
        prev = "GENESIS"
        for i in range(1, 6):
            row = dict(ts=1000 + i, user_id=2, action="VIEW", item_id=1, result="OK", detail=f"event {i}")
            tag = _chain_tag(prev, row) if secure else ""
            db.execute("INSERT INTO audit_log(ts,user_id,action,item_id,result,detail,prev_hash,tag)"
                       " VALUES (?,?,?,?,?,?,?,?)",
                       (row["ts"], row["user_id"], row["action"], row["item_id"], row["result"],
                        row["detail"], prev if secure else "", tag))
            prev = tag


def start_server(flask_app):
    server = make_server("127.0.0.1", 0, flask_app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"
