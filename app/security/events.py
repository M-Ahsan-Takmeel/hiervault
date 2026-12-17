# OWNER: Amina (Security + Testing layer)
# PURPOSE: one place that sends security events to Kundi's audit log.
# Callers use events.log(...) so the audit backend can be swapped or faked in tests.
import logging

_py_log = logging.getLogger("hiervault.security")


def _clean(text: str, limit: int = 200) -> str:
    # Strip control characters so nobody can forge extra audit lines.
    return "".join(ch for ch in str(text) if ch.isprintable())[:limit]


def log(user_id, action, item_id=None, result="OK", detail=""):
    detail = _clean(detail)
    try:
        from app.audit.chain import log_event  # Kundi's function (docs/interfaces.md)
    except ImportError:
        # Audit layer not written yet: fall back to the normal Python log so
        # nothing is silently lost during development.
        _py_log.warning("AUDIT %s user=%s item=%s result=%s %s", action, user_id, item_id, result, detail)
        return
    log_event(user_id, action, item_id, result, detail)
