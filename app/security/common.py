# OWNER: Amina (Security + Testing layer)
# PURPOSE: small helpers shared by every module of the security layer.
import os
import time

from flask import current_app, has_app_context, request


def secure_mode() -> bool:
    """True when SECURE_MODE=1. Works inside and outside a Flask app context."""
    if has_app_context():
        return bool(current_app.config.get("SECURE_MODE", False))
    return os.getenv("SECURE_MODE", "0") == "1"


def now() -> int:
    return int(time.time())


def client_ip() -> str:
    # remote_addr only. X-Forwarded-For is attacker-controlled unless a trusted
    # proxy sets it, so we deliberately do not read it.
    return request.remote_addr or "unknown"


def wants_json() -> bool:
    """API routes, JSON bodies and Accept: application/json get JSON answers."""
    if request.path.startswith("/api/") or request.is_json:
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept
