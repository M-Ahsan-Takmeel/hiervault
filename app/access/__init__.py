# OWNER: Ahsan (Backend layer)
# PURPOSE: blueprint 'access' (admin console lives here; check_access in policy.py has no routes of its own).
from flask import Blueprint

bp = Blueprint("access", __name__)

from app.access import admin_routes  # noqa: E402,F401
