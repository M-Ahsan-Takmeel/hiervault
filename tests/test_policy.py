# OWNER: Ahsan (Backend layer)
# Tests for app/access/policy.py: every Bell-LaPadula / Biba / need-to-know / item-policy rule.
import pytest

from app.access.policy import check_access
from app.security.common import now

SECURE = {"SECURE_MODE": True}


def user(clearance=1, integrity=1, department_id=1, role="user", user_id=1):
    return {"id": user_id, "username": "u", "department_id": department_id,
            "clearance": clearance, "integrity": integrity, "role": role}


def item(classification=1, integrity=1, department_id=1, item_id=1, **extra):
    base = {"id": item_id, "title": "t", "type": "document", "department_id": department_id,
            "classification": classification, "integrity": integrity, "owner_id": 1,
            "expires_at": None, "view_cap": None, "views": 0, "revoked": 0}
    base.update(extra)
    return base


@pytest.fixture(autouse=True)
def _secure(real_app):
    app = real_app(True)
    ctx = app.app_context()
    ctx.push()
    yield
    ctx.pop()


def test_matching_user_can_view():
    assert check_access(user(clearance=2), item(classification=1), "view").allowed


def test_no_read_up_blocks_view():
    d = check_access(user(clearance=0), item(classification=2), "view")
    assert not d.allowed and "read-up" in d.reason


def test_no_read_up_blocks_edit_and_download_too():
    assert not check_access(user(clearance=0), item(classification=2), "edit").allowed
    assert not check_access(user(clearance=0), item(classification=2), "download").allowed


def test_need_to_know_same_department_allowed():
    assert check_access(user(department_id=5, clearance=2), item(department_id=5, classification=1), "view").allowed


def test_need_to_know_blocks_other_department(monkeypatch):
    monkeypatch.setattr("app.access.policy._has_grant", lambda uid, iid: False)
    d = check_access(user(department_id=5, clearance=3), item(department_id=9, classification=1), "view")
    assert not d.allowed and "need-to-know" in d.reason


def test_grant_overrides_need_to_know(monkeypatch):
    monkeypatch.setattr("app.access.policy._has_grant", lambda uid, iid: True)
    d = check_access(user(department_id=5, clearance=3), item(department_id=9, classification=1), "view")
    assert d.allowed


def test_revoked_item_blocked():
    d = check_access(user(clearance=3), item(classification=1, revoked=1), "view")
    assert not d.allowed and "revoked" in d.reason


def test_expired_item_blocked():
    d = check_access(user(clearance=3), item(classification=1, expires_at=now() - 10), "view")
    assert not d.allowed and "expired" in d.reason


def test_future_expiry_allowed():
    assert check_access(user(clearance=3), item(classification=1, expires_at=now() + 1000), "view").allowed


def test_view_cap_reached_blocks_view_only():
    capped = item(classification=1, view_cap=2, views=2)
    d = check_access(user(clearance=3), capped, "view")
    assert not d.allowed and "cap" in d.reason
    # a reached view cap does not block edit/download (different action, different rule)
    assert check_access(user(clearance=1), capped, "edit").allowed


def test_view_cap_not_yet_reached_allowed():
    assert check_access(user(clearance=3), item(classification=1, view_cap=5, views=2), "view").allowed


def test_no_write_down_blocks_edit():
    d = check_access(user(clearance=3, integrity=2), item(classification=1, integrity=1), "edit")
    assert not d.allowed and "write-down" in d.reason


def test_write_down_does_not_affect_view_or_download():
    high_clearance_low_item = item(classification=0, integrity=0)
    assert check_access(user(clearance=3), high_clearance_low_item, "view").allowed
    assert check_access(user(clearance=3), high_clearance_low_item, "download").allowed


def test_matching_clearance_allows_edit():
    assert check_access(user(clearance=2, integrity=2), item(classification=2, integrity=2), "edit").allowed


def test_biba_no_write_up_blocks_edit():
    d = check_access(user(clearance=2, integrity=0), item(classification=2, integrity=2), "edit")
    assert not d.allowed and "write-up" in d.reason


def test_biba_allows_equal_or_higher_integrity_to_edit():
    assert check_access(user(clearance=2, integrity=2), item(classification=2, integrity=1), "edit").allowed


def test_declassify_requires_officer_role():
    d = check_access(user(clearance=3, role="user"), item(classification=1), "declassify")
    assert not d.allowed and "officer" in d.reason


def test_declassify_allowed_for_officer():
    assert check_access(user(clearance=3, role="officer"), item(classification=1), "declassify").allowed


def test_officer_still_subject_to_no_read_up_for_declassify():
    d = check_access(user(clearance=0, role="officer"), item(classification=3), "declassify")
    assert not d.allowed and "read-up" in d.reason


def test_no_user_denied():
    d = check_access(None, item(classification=1), "view")
    assert not d.allowed and "session" in d.reason


def test_no_item_denied():
    d = check_access(user(clearance=3), None, "view")
    assert not d.allowed


def test_unknown_action_denied():
    d = check_access(user(clearance=3), item(classification=1), "delete-everything")
    assert not d.allowed and "unknown action" in d.reason


def test_admin_role_has_no_special_clearance_bypass():
    """An admin is still bound by Bell-LaPadula; 'admin' only affects role_required on routes."""
    d = check_access(user(clearance=1, role="admin"), item(classification=3), "view")
    assert not d.allowed and "read-up" in d.reason


def test_vulnerable_mode_allows_everything(real_app):
    app = real_app(False)
    with app.app_context():
        d = check_access(user(clearance=0), item(classification=3, revoked=1), "edit")
        assert d.allowed
