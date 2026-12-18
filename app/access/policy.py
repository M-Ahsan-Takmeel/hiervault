# OWNER: Ahsan (Backend layer)
"""The access engine: every allow/deny decision in HierVault is made here.

Model: Bell-LaPadula (confidentiality) + department compartments + Biba (integrity).
  * clearance / classification : 0 Public .. 3 Secret   (confidentiality scale)
  * integrity (user and item)  : 0 Low .. 2 High        (separate integrity scale)

check_access() is a PURE check: it does not log and does not consume a view.
The route does: login_required -> check_access -> consume_view -> service -> log_event.
The first rule that fails denies, and its text becomes the reason (stored in the audit log; HTML
pages show only a generic "Access denied", while the JSON API/demo returns the reason).
ignore_mode=True applies the rules even in SECURE_MODE=0 so the dashboard list stays filtered.
"""
import time
from dataclasses import dataclass

from app import db
from app.security.common import secure_mode
from app.config import CLEARANCE, INTEGRITY, ROLES

ACTIONS = ("view", "edit", "download", "declassify")
ITEM_TYPES = ("secret", "document")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

    def __bool__(self):
        # Fail safe: `if check_access(...)` means "if allowed", never "if a Decision object exists".
        return self.allowed


def _deny(reason):
    return Decision(False, reason)


def _allow(reason="allowed"):
    return Decision(True, reason)


def _now():
    return time.time()


def _has_grant(user_id, item_id):
    """An explicit need-to-know exception: a row in `grants`."""
    return db.query_one("SELECT 1 AS ok FROM grants WHERE user_id=? AND item_id=?", (user_id, item_id)) is not None


# ---------------------------------------------------------------- items

def check_access(user, item, action, ignore_mode=False):
    """Decide whether `user` may do `action` ('view'|'edit'|'download'|'declassify') on `item`.

    ignore_mode=True applies the real rules even in SECURE_MODE=0. The dashboard uses it to
    keep its list filtered in both modes ("UI-only protection" weakness in the demo), while a
    direct URL still bypasses the check in vulnerable mode."""
    if not secure_mode() and not ignore_mode:
        # INTENTIONALLY VULNERABLE (SECURE_MODE=0): no checks at all - the IDOR / Biba demos rely on it.
        # Contract: docs/interfaces.md.
        return _allow()
    if not user:
        return _deny("no valid session (not authenticated)")
    if not item:
        return _deny("item not found")
    if action not in ACTIONS:
        return _deny("unknown action: %s" % action)

    # Only officers declassify. Checked first because it is the cheapest, clearest reason.
    if action == "declassify" and user["role"] != "officer":
        return _deny("only an officer can declassify")

    # 1. No read-up (Bell-LaPadula simple security property).
    #    There is no admin bypass: an admin is limited by their own clearance like anyone else.
    if user["clearance"] < item["classification"]:
        return _deny("no read-up: clearance %d < classification %d" % (user["clearance"], item["classification"]))

    # 2. Need-to-know: same department, or an explicit grant.
    if user["department_id"] != item["department_id"] and not _has_grant(user["id"], item["id"]):
        return _deny("need-to-know: user department %s != item department %s"
                     % (user["department_id"], item["department_id"]))

    # 3. Item policies.
    if item.get("revoked"):
        return _deny("item is revoked")
    expires_at = item.get("expires_at")
    if expires_at and _now() > expires_at:
        return _deny("item has expired")
    if action in ("view", "download"):
        cap = item.get("view_cap")           # None = unlimited
        if cap is not None and item.get("views", 0) >= cap:
            return _deny("view cap reached (%d of %d)" % (item.get("views", 0), cap))

    # 4 and 5. Writes only.
    if action == "edit":
        # No write-down (Bell-LaPadula *-property): cannot put content into a lower-classified item.
        if item["classification"] < user["clearance"]:
            return _deny("no write-down: classification %d < clearance %d" % (item["classification"], user["clearance"]))
        # No write-up (Biba): cannot modify an item more trusted than you.
        if user["integrity"] < item["integrity"]:
            return _deny("no write-up (Biba): integrity %d < item integrity %d" % (user["integrity"], item["integrity"]))

    if action == "declassify" and item["classification"] <= CLEARANCE["PUBLIC"]:
        return _deny("item is already Public")

    return _allow()


def check_declassify_target(item, new_level):
    """The level an officer wants to lower an item to must be a real level, strictly below the current one."""
    if new_level not in CLEARANCE.values():
        return _deny("invalid classification level")
    if new_level >= item["classification"]:
        return _deny("declassification must lower the classification (%d -> %d)" % (item["classification"], new_level))
    return _allow()


def can_create_items(user):
    """Public-level accounts are read-only: an administrator adds documents for them."""
    return bool(user) and user["clearance"] > CLEARANCE["PUBLIC"]


def check_create(user, meta):
    """Rules for a NEW item. `meta` has type, department_id, classification, integrity, view_cap."""
    if not user:
        return _deny("not authenticated")
    if not can_create_items(user):
        return _deny("public-level accounts cannot create items; ask an admin to add documents")
    if meta.get("type") not in ITEM_TYPES:
        return _deny("invalid item type")
    if meta.get("department_id") != user["department_id"]:
        return _deny("need-to-know: cannot create items in another department")
    # Equal only: lower would be a write-down, higher a blind write-up the creator could never read back.
    if meta.get("classification") != user["clearance"]:
        return _deny("items must be created at your own clearance level (%d), got %s"
                     % (user["clearance"], meta.get("classification")))
    if meta.get("integrity") not in INTEGRITY.values():
        return _deny("invalid integrity level")
    if meta["integrity"] > user["integrity"]:
        return _deny("no write-up (Biba): cannot create an item above your integrity %d" % user["integrity"])
    cap = meta.get("view_cap")
    if cap is not None and cap < 1:
        return _deny("view cap must be at least 1")
    return _allow()


def check_revoke(user, item):
    """Revoking is allowed to the item's owner or an officer, who must also be able to read the item."""
    if not user:
        return _deny("not authenticated")
    if user["role"] != "officer" and user["id"] != item["owner_id"]:
        return _deny("only the owner or an officer can revoke")
    if user["clearance"] < item["classification"]:
        return _deny("no read-up: clearance %d < classification %d" % (user["clearance"], item["classification"]))
    if user["department_id"] != item["department_id"] and not _has_grant(user["id"], item["id"]):
        return _deny("need-to-know: user department %s != item department %s"
                     % (user["department_id"], item["department_id"]))
    return _allow()


# ---------------------------------------------------------------- admin console

def _check_admin(actor):
    if not actor or actor["role"] != "admin":
        return _deny("admin role required")
    return None


def check_admin_create_user(actor, clearance, integrity, role):
    """An admin can create users only up to their own levels (no creating a Secret user as a Confidential admin)."""
    bad = _check_admin(actor)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if clearance not in CLEARANCE.values():
        return _deny("invalid clearance")
    if integrity not in INTEGRITY.values():
        return _deny("invalid integrity")
    if role not in ROLES:
        return _deny("invalid role")
    if clearance > actor["clearance"]:
        return _deny("promotion cap: clearance %d > your clearance %d" % (clearance, actor["clearance"]))
    if integrity > actor["integrity"]:
        return _deny("promotion cap: integrity %d > your integrity %d" % (integrity, actor["integrity"]))
    return _allow()


def _check_can_manage(actor, target):
    bad = _check_admin(actor)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if not target:
        return _deny("user not found")
    if target["id"] == actor["id"]:
        return _deny("cannot change your own clearance or department")
    if target["clearance"] > actor["clearance"]:
        return _deny("cannot manage a user above your clearance")
    return None


def check_admin_change_clearance(actor, target, new_clearance):
    bad = _check_can_manage(actor, target)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if new_clearance not in CLEARANCE.values():
        return _deny("invalid clearance")
    if new_clearance > actor["clearance"]:
        return _deny("promotion cap: clearance %d > your clearance %d" % (new_clearance, actor["clearance"]))
    return _allow()


def check_admin_change_department(actor, target, new_department_id):
    bad = _check_can_manage(actor, target)
    if bad is not None:      # not `if bad:` - a deny Decision is falsy by design
        return bad
    if new_department_id is None:
        return _deny("invalid department")
    return _allow()
