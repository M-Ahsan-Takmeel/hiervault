# OWNER: Amina (Security + Testing layer)
# PURPOSE: blueprint 'auth'. Register it in the app factory:  app.register_blueprint(auth.bp)
from flask import Blueprint

bp = Blueprint("auth", __name__)

from app.auth.decorators import current_user, current_session, login_required, role_required  # noqa: E402,F401
from app.auth import routes  # noqa: E402,F401  (registers the routes on bp)
