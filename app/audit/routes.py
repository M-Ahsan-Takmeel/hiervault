# OWNER: Ahsan (Backend layer)  - the log itself (log_event, verify_chain) is Kundi's: app/audit/chain.py
# PURPOSE: audit pages: recent entries, integrity verification, checkpoint export.
from flask import Response, abort, jsonify, render_template

from app import db
from app.audit import bp
from app.audit import chain
from app.auth import role_required
from app.security.common import wants_json

RECENT = 200


def _recent_entries():
    return db.query_all(
        "SELECT a.id, a.ts, a.user_id, u.username, a.action, a.item_id, a.result, a.detail "
        "FROM audit_log a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT ?", (RECENT,))


@bp.route("/audit/")
@role_required("admin", "officer")
def index():
    return render_template("audit_verify.html", result=None, entries=_recent_entries(), recent=RECENT)


@bp.route("/audit/verify")
@role_required("admin", "officer")
def verify():
    result = chain.verify_chain()           # {ok, first_broken_id, checked}
    if wants_json():
        return jsonify(result)
    return render_template("audit_verify.html", result=result, entries=_recent_entries(), recent=RECENT)


@bp.route("/audit/checkpoint")
@role_required("admin", "officer")
def checkpoint():
    """Newest chain checkpoint as text, to keep OUTSIDE the database (detects deletion of the newest rows)."""
    cp = chain.read_checkpoint()
    if cp is None:
        abort(404)
    return Response(f"{cp['entry_id']},{cp['tag']}\n", mimetype="text/plain",
                    headers={"Content-Disposition": 'attachment; filename="audit-checkpoint.txt"'})
