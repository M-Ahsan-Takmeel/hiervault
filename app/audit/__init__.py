# OWNER: Kundi (Database layer)
# PURPOSE: blueprint 'audit'.
from flask import Blueprint

bp = Blueprint("audit", __name__)

from app.audit import routes  # noqa: E402,F401
