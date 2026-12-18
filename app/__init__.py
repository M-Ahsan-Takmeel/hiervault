# OWNER: Shared (set up by Ahsan; Kundi added DB/crypto config and db.init_app - message the team before changing this file)
import logging
import os

from dotenv import load_dotenv
from flask import Flask

load_dotenv()

_TRUE = ("1", "true", "yes", "on")


def _flag(name, default="0") -> bool:
    """SECURE_MODE=1, true, yes or on all mean secure. (Before, only the exact string '1' did, so
    'SECURE_MODE=true' silently ran the app in the VULNERABLE mode.)"""
    return os.getenv(name, default).strip().lower() in _TRUE


def create_app(database=None):
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev")
    app.config["SECURE_MODE"] = _flag("SECURE_MODE")
    app.config["DATABASE"] = database or os.getenv("DATABASE", "hiervault.db")
    app.config["MASTER_KEY"] = os.getenv("MASTER_KEY")      # see app/vault/crypto.py
    app.config["AUDIT_SEED"] = os.getenv("AUDIT_SEED")      # see app/audit/chain.py
    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024          # 1 MB: a huge request body cannot exhaust memory

    if app.config["SECURE_MODE"]:
        # Fail at start-up with a clear message rather than with a 500 on the first request.
        missing = [n for n in ("MASTER_KEY", "AUDIT_SEED") if not app.config[n]]
        if missing:
            raise RuntimeError(
                "SECURE_MODE=1 needs " + " and ".join(missing) + " in .env (see .env.example). "
                "Generate a key with: python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\"")
        if app.config["AUDIT_SEED"] == "change-me":
            logging.getLogger("hiervault").warning("AUDIT_SEED is still the example value 'change-me'.")

    from app import db
    db.init_app(app)

    # `python run.py` must work on a brand-new checkout: create the tables if they are not there yet.
    with app.app_context():
        has_tables = db.get_db().execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone()
        if not has_tables:
            db.init_db()

    from app.auth import bp as auth_bp, current_user
    app.register_blueprint(auth_bp)

    from app.audit import bp as audit_bp
    app.register_blueprint(audit_bp)

    from app.vault import bp as vault_bp
    app.register_blueprint(vault_bp)

    from app.access import bp as access_bp
    app.register_blueprint(access_bp)

    @app.context_processor
    def _inject_user():
        # Every page (admin, item, audit...) gets `user`, so the header always shows who is logged
        # in plus the logout button. Before, only the dashboard passed it.
        # `me` is the name Ahsan's templates use; `user` is the name the rest of the code uses.
        from app.config import CLEARANCE, CLEARANCE_NAMES, INTEGRITY_NAMES
        try:
            u = current_user()
        except Exception:          # an error page must still render if the database is the problem
            u = None
        return {"user": u, "me": u, "secure_mode": app.config["SECURE_MODE"],
                "can_create": bool(u) and u["clearance"] > CLEARANCE["PUBLIC"],
                "CLEARANCE_NAMES": CLEARANCE_NAMES, "INTEGRITY_NAMES": INTEGRITY_NAMES}

    @app.template_filter("ts")
    def _fmt_ts(value):
        from datetime import datetime, timezone
        if not value:
            return "-"
        return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    # ---------------------------------------------------------------- error pages
    from werkzeug.exceptions import HTTPException

    _HTTP_MESSAGES = {
        400: "Bad request.",
        403: "Access denied. You do not have permission to view this page.",
        404: "Page not found.",
        405: "Method not allowed.",
    }

    @app.errorhandler(HTTPException)
    def _http_error(err):
        from flask import jsonify, render_template
        from app.security.common import wants_json
        code = err.code or 500
        if wants_json():
            return jsonify(error=_HTTP_MESSAGES.get(code, err.description)), code
        return render_template("error.html", code=code,
                               message=_HTTP_MESSAGES.get(code, err.description)), code

    @app.errorhandler(Exception)
    def _unhandled_error(err):
        from flask import jsonify, render_template
        from app.security.common import wants_json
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
