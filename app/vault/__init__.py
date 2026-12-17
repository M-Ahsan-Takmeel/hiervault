# OWNER: Ahsan (Backend layer) - blueprint registration stays Ahsan's; service.py/crypto.py above are Kundi's.
from flask import Blueprint

bp = Blueprint("vault", __name__)

from app.vault import routes  # noqa: E402,F401
