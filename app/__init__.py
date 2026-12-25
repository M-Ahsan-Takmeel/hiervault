# OWNER: Ahsan (Backend, access control & encryption) - shared app factory; coordinate before changing
"""Application factory for HierVault.

Wires configuration, blueprints, security headers, error pages and the shared template
context. Behaviour is identical in both modes; only SECURE_MODE-specific branches differ
and those are documented in the module that owns the security control.
"""
import os
import secrets

from dotenv import load_dotenv
from flask import Flask

load_dotenv()


def create_app(database=None):
    from app.security import configured_mode

    app = Flask(__name__)
    # Flask signs flash messages with this key. Authentication uses a separate
    # opaque cookie. A random per-process fallback suffices for the local demo.
    secret = os.getenv("SECRET_KEY", "").strip()
    app.config["SECRET_KEY"] = secrets.token_hex(32) if secret in ("", "dev", "change-me") else secret
    app.config["SECURE_MODE"] = configured_mode()
    app.config["DATABASE"] = database or os.getenv("DATABASE", "hiervault.db")
    app.config["MASTER_KEY"] = os.getenv("MASTER_KEY")      # see app/crypto.py
    app.config["AUDIT_SEED"] = os.getenv("AUDIT_SEED")      # see app/audit.py
    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024          # 1 MB: a huge request body cannot exhaust memory

    if app.config["SECURE_MODE"]:
        # Fail at start-up with a clear message rather than with a 500 on the first request.
        missing = [name for name in ("MASTER_KEY", "AUDIT_SEED") if not app.config[name]]
        if missing:
            raise RuntimeError(
                "SECURE_MODE=1 needs " + " and ".join(missing) + " in .env (see .env.example). "
                "Generate a key with: python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\"")
        if app.config["AUDIT_SEED"].strip() in ("", "change-me"):
            raise RuntimeError("Set a private AUDIT_SEED before starting secure mode.")
        from app.crypto import decode_master_key
        decode_master_key(app.config["MASTER_KEY"])

    from app import db
    db.init_app(app)

    # `python run.py` must work on a brand-new checkout: create the tables if they are not there yet.
    with app.app_context():
        has_tables = db.get_db().execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone()
        if not has_tables:
            db.init_db()

    from app.auth import bp as auth_bp
    app.register_blueprint(auth_bp)

    from app.audit import bp as audit_bp
    app.register_blueprint(audit_bp)

    from app.vault import bp as vault_bp
    app.register_blueprint(vault_bp)

    from app.access import bp as access_bp
    app.register_blueprint(access_bp)

    @app.context_processor
    def inject_template_context():
        """Provide the signed-in user and display labels to every template."""
        from app.access import can_create_items
        from app.auth import current_user
        from app.config import CLEARANCE_NAMES, INTEGRITY_NAMES
        try:
            current = current_user()
        except Exception:          # an error page must still render if the database is the problem
            current = None
        return {"user": current, "secure_mode": app.config["SECURE_MODE"],
                "can_create": can_create_items(current),
                "CLEARANCE_NAMES": CLEARANCE_NAMES, "INTEGRITY_NAMES": INTEGRITY_NAMES}

    @app.template_filter("ts")
    def format_timestamp(value):
        from datetime import datetime, timezone
        if not value:
            return "-"
        return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    @app.url_value_preprocessor
    def validate_row_ids(endpoint, values):
        # Python integers can exceed SQLite's signed 64-bit row ids. Reject
        # impossible ids before any route or audit query binds them.
        from flask import abort
        for key in ("item_id", "user_id"):
            if values and values.get(key, 0) > 2**63 - 1:
                abort(404)

    @app.after_request
    def add_security_headers(resp):
        # Keep vault pages out of caches, forbid framing and prevent browsers
        # from interpreting downloaded user data as active HTML.
        resp.headers.setdefault("Content-Security-Policy",
                                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        # send_file sets no-cache (which permits storage and revalidation).
        # Override that default for sensitive downloads as well as HTML.
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------------------------------------------------------------- error pages
    from werkzeug.exceptions import HTTPException

    http_messages = {
        400: "Bad request.",
        403: "Access denied. You do not have permission to view this page.",
        404: "Page not found.",
        405: "Method not allowed.",
    }

    @app.errorhandler(HTTPException)
    def handle_http_error(err):
        from flask import jsonify, render_template
        from app.security import wants_json
        code = err.code or 500
        if wants_json():
            return jsonify(error=http_messages.get(code, err.description)), code
        return render_template("error.html", code=code,
                               message=http_messages.get(code, err.description)), code

    @app.errorhandler(Exception)
    def handle_unhandled_error(err):
        from flask import jsonify, render_template
        from app.security import wants_json
        app.logger.exception("Unhandled error: %s", err)
        if wants_json():
            return jsonify(error="internal server error"), 500
        return render_template("error.html", code=500,
                               message="Something went wrong on our side."), 500

    @app.route("/")
    def index():
        from flask import redirect, url_for
        return redirect(url_for("auth.login"))

    return app
