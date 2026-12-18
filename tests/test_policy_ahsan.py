# OWNER: Ahsan (Backend layer)
"""Unit tests for every access rule in app/access/policy.py. No database and no Flask needed:
grants and the clock are replaced with fakes."""
import pytest

from app.access import policy

PUBLIC, INTERNAL, CONFIDENTIAL, SECRET = 0, 1, 2, 3
LOW, MEDIUM, HIGH = 0, 1, 2
NOW = 1_000_000


def user(id=1, dept=1, clearance=CONFIDENTIAL, integrity=MEDIUM, role="user"):
    return {"id": id, "username": "u%d" % id, "department_id": dept, "clearance": clearance,
            "integrity": integrity, "role": role}


def item(id=10, dept=1, classification=CONFIDENTIAL, integrity=MEDIUM, owner=99, expires_at=None,
         view_cap=None, views=0, revoked=0):
    return {"id": id, "title": "t", "type": "document", "department_id": dept, "classification": classification,
            "integrity": integrity, "owner_id": owner, "expires_at": expires_at, "view_cap": view_cap,
            "views": views, "revoked": revoked}


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    grants = set()
    monkeypatch.setattr(policy, "_has_grant", lambda uid, iid: (uid, iid) in grants)
    monkeypatch.setattr(policy, "_now", lambda: NOW)
    # The merged policy.check_access allows everything in SECURE_MODE=0 (docs/interfaces.md); these unit
    # tests are about the SECURE rules, so pretend secure mode is on (no Flask app needed).
    monkeypatch.setattr(policy, "secure_mode", lambda: True)
    return grants


# ---------------------------------------------------------------- Decision

def test_denied_decision_is_falsy_and_allowed_is_truthy():
    assert not policy.Decision(False, "x")
    assert policy.Decision(True, "x")


def test_inputs_missing_or_unknown_action():
    assert not policy.check_access(None, item(), "view").allowed
    assert not policy.check_access(user(), None, "view").allowed
    assert not policy.check_access(user(), item(), "delete").allowed


# ---------------------------------------------------------------- read rules

def test_same_level_same_department_can_view():
    assert policy.check_access(user(), item(), "view").allowed


@pytest.mark.parametrize("clearance,classification,allowed", [
    (PUBLIC, PUBLIC, True), (INTERNAL, PUBLIC, True), (SECRET, CONFIDENTIAL, True),
    (INTERNAL, CONFIDENTIAL, False), (CONFIDENTIAL, SECRET, False), (PUBLIC, INTERNAL, False)])
def test_no_read_up(clearance, classification, allowed):
    d = policy.check_access(user(clearance=clearance), item(classification=classification), "view")
    assert d.allowed is allowed
    if not allowed:
        assert d.reason.startswith("no read-up")


def test_need_to_know_other_department_denied():
    d = policy.check_access(user(dept=1, clearance=SECRET), item(dept=2, classification=PUBLIC), "view")
    assert not d.allowed and d.reason.startswith("need-to-know")


def test_grant_overrides_department(fakes):
    fakes.add((1, 10))
    assert policy.check_access(user(dept=1), item(id=10, dept=2), "view").allowed


def test_grant_does_not_override_clearance(fakes):
    fakes.add((1, 10))
    d = policy.check_access(user(dept=1, clearance=INTERNAL), item(id=10, dept=2, classification=SECRET), "view")
    assert not d.allowed and d.reason.startswith("no read-up")


def test_rules_are_applied_in_order_read_up_before_need_to_know():
    d = policy.check_access(user(dept=1, clearance=INTERNAL), item(dept=2, classification=SECRET), "view")
    assert d.reason.startswith("no read-up")


# ---------------------------------------------------------------- item policies

def test_revoked_item_denied():
    assert not policy.check_access(user(), item(revoked=1), "view").allowed


def test_expired_item_denied_and_future_expiry_allowed():
    assert not policy.check_access(user(), item(expires_at=NOW - 1), "view").allowed
    assert policy.check_access(user(), item(expires_at=NOW + 1), "view").allowed


def test_view_cap():
    assert policy.check_access(user(), item(view_cap=3, views=2), "view").allowed
    assert not policy.check_access(user(), item(view_cap=3, views=3), "view").allowed
    assert not policy.check_access(user(), item(view_cap=3, views=3), "download").allowed


def test_no_cap_means_unlimited():
    assert policy.check_access(user(), item(view_cap=None, views=10_000), "view").allowed


def test_view_cap_does_not_block_edit():
    assert policy.check_access(user(), item(view_cap=1, views=1), "edit").allowed


# ---------------------------------------------------------------- write rules

def test_edit_allowed_at_same_level_and_integrity():
    assert policy.check_access(user(), item(), "edit").allowed


def test_no_write_down():
    d = policy.check_access(user(clearance=SECRET), item(classification=CONFIDENTIAL), "edit")
    assert not d.allowed and d.reason.startswith("no write-down")


def test_biba_no_write_up():
    d = policy.check_access(user(integrity=MEDIUM), item(integrity=HIGH), "edit")
    assert not d.allowed and "Biba" in d.reason


def test_biba_equal_or_lower_integrity_item_is_editable():
    assert policy.check_access(user(integrity=HIGH), item(integrity=MEDIUM), "edit").allowed
    assert policy.check_access(user(integrity=LOW), item(integrity=LOW), "edit").allowed


def test_high_clearance_does_not_buy_integrity():
    # Secret clearance and Low integrity: may read a Secret item but not edit a High-integrity one.
    u = user(clearance=SECRET, integrity=LOW)
    i = item(classification=SECRET, integrity=HIGH)
    assert policy.check_access(u, i, "view").allowed
    assert not policy.check_access(u, i, "edit").allowed


# ---------------------------------------------------------------- admin has no bypass

def test_admin_cannot_read_above_own_clearance():
    admin = user(role="admin", clearance=CONFIDENTIAL)
    assert not policy.check_access(admin, item(classification=SECRET), "view").allowed


def test_admin_still_needs_need_to_know():
    admin = user(role="admin", dept=3, clearance=SECRET)
    assert not policy.check_access(admin, item(dept=1, classification=PUBLIC), "view").allowed


# ---------------------------------------------------------------- declassify

def test_only_officer_can_declassify():
    assert not policy.check_access(user(role="user", clearance=SECRET), item(classification=SECRET), "declassify").allowed
    assert not policy.check_access(user(role="admin", clearance=SECRET), item(classification=SECRET), "declassify").allowed
    assert policy.check_access(user(role="officer", clearance=SECRET), item(classification=SECRET), "declassify").allowed


def test_officer_still_bound_by_clearance_and_department():
    assert not policy.check_access(user(role="officer", clearance=CONFIDENTIAL), item(classification=SECRET), "declassify").allowed
    assert not policy.check_access(user(role="officer", clearance=SECRET, dept=1), item(dept=2, classification=SECRET), "declassify").allowed


def test_cannot_declassify_public_item():
    assert not policy.check_access(user(role="officer", clearance=SECRET), item(classification=PUBLIC), "declassify").allowed


def test_declassify_target_must_lower():
    i = item(classification=SECRET)
    assert policy.check_declassify_target(i, CONFIDENTIAL).allowed
    assert not policy.check_declassify_target(i, SECRET).allowed
    assert not policy.check_declassify_target(i, 9).allowed


# ---------------------------------------------------------------- create / revoke

def new(**kw):
    meta = {"type": "document", "department_id": 1, "classification": CONFIDENTIAL, "integrity": MEDIUM, "view_cap": None}
    meta.update(kw)
    return meta


def test_create_at_own_level_ok():
    assert policy.check_create(user(), new()).allowed


@pytest.mark.parametrize("kw", [
    {"classification": INTERNAL},          # write-down
    {"classification": SECRET},            # blind write-up
    {"department_id": 2},                  # other department
    {"integrity": HIGH},                   # Biba: above own integrity
    {"type": "weird"}, {"view_cap": 0}, {"integrity": 7}])
def test_create_rejections(kw):
    assert not policy.check_create(user(), new(**kw)).allowed


def test_revoke_owner_or_officer_only():
    assert policy.check_revoke(user(id=5), item(owner=5)).allowed
    assert policy.check_revoke(user(id=6, role="officer"), item(owner=5)).allowed
    assert not policy.check_revoke(user(id=7), item(owner=5)).allowed


def test_owner_cannot_revoke_item_above_clearance():
    assert not policy.check_revoke(user(id=5, clearance=INTERNAL), item(owner=5, classification=SECRET)).allowed


# ---------------------------------------------------------------- admin console rules

def admin(**kw):
    return user(id=50, role="admin", clearance=CONFIDENTIAL, integrity=MEDIUM, **kw)


def test_admin_rules_require_admin_role():
    assert not policy.check_admin_create_user(user(), INTERNAL, LOW, "user").allowed
    assert not policy.check_admin_change_clearance(user(), user(id=2), INTERNAL).allowed
    assert not policy.check_admin_change_department(user(), user(id=2), 2).allowed


def test_create_user_capped_at_admin_levels():
    assert policy.check_admin_create_user(admin(), CONFIDENTIAL, MEDIUM, "user").allowed
    assert not policy.check_admin_create_user(admin(), SECRET, LOW, "user").allowed
    assert not policy.check_admin_create_user(admin(), INTERNAL, HIGH, "user").allowed
    assert not policy.check_admin_create_user(admin(), INTERNAL, LOW, "superuser").allowed


def test_admin_cannot_change_own_clearance_or_department():
    me = admin()
    assert not policy.check_admin_change_clearance(me, me, PUBLIC).allowed
    assert not policy.check_admin_change_department(me, me, 2).allowed


def test_promotion_capped_at_granter_level():
    target = user(id=2, clearance=INTERNAL)
    assert policy.check_admin_change_clearance(admin(), target, CONFIDENTIAL).allowed
    d = policy.check_admin_change_clearance(admin(), target, SECRET)
    assert not d.allowed and d.reason.startswith("promotion cap")


def test_admin_cannot_manage_user_above_their_clearance():
    boss = user(id=3, clearance=SECRET)
    assert not policy.check_admin_change_clearance(admin(), boss, PUBLIC).allowed
    assert not policy.check_admin_change_department(admin(), boss, 2).allowed


def test_admin_change_department_ok_and_missing_target():
    assert policy.check_admin_change_department(admin(), user(id=2, clearance=INTERNAL), 2).allowed
    assert not policy.check_admin_change_department(admin(), None, 2).allowed


# ---------------------------------------------------------------- public accounts are read-only

def test_public_accounts_cannot_create_items():
    public = user(clearance=PUBLIC)
    d = policy.check_create(public, new(classification=PUBLIC, integrity=LOW))
    assert not d.allowed and "public" in d.reason.lower()
    assert not policy.can_create_items(public)
    assert policy.can_create_items(user(clearance=INTERNAL))
