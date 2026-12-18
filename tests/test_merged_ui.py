# OWNER: Ahsan (Backend layer) - added when his backend was merged into the fixed project.
# Browser-style (HTML form) flows on the REAL app: GET pages, create/edit forms, revoke, search page,
# audit pages. Item ids: see tests/test_integration.py (seeded fixture).
import pytest

from app import db
from tests.test_integration import login, PW, seeded  # noqa: F401


def _csrf(client):
    import re
    page = client.get("/dashboard").data.decode()          # every page carries the logout form's token
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def _form_login(app, user):
    c = app.test_client()
    r = c.post("/login", data={"username": user, "password": PW})
    assert r.status_code in (200, 302), r.status_code
    return c


@pytest.mark.parametrize("secure", [True, False])
@pytest.mark.parametrize("user", ["public_user", "internal_user", "conf_user", "secret_user", "admin", "officer"])
def test_every_page_renders_for_every_role(seeded, secure, user):
    app = seeded(secure)
    c = _form_login(app, user)
    for path in ("/dashboard", "/items/new", "/search", "/search?q=memo", "/items/2"):
        assert c.get(path).status_code in (200, 403), path
    if user in ("admin", "officer"):
        for path in ("/audit/", "/audit/verify"):
            assert c.get(path).status_code == 200, path
    if user == "admin":
        assert c.get("/admin").status_code == 200


def test_new_and_edit_pages_are_forms(seeded):
    app = seeded(True)
    c = _form_login(app, "internal_user")
    page = c.get("/items/new").data
    assert b'action="/items/new"' in page and b"csrf_token" in page
    edit = c.get("/items/2/edit")
    assert edit.status_code == 200 and b'action="/items/2/edit"' in edit.data
    assert c.get("/items/4/edit").status_code == 403          # above clearance: no form either


def test_html_create_with_view_cap_and_expiry(seeded):
    app = seeded(True)
    c = _form_login(app, "internal_user")
    r = c.post("/items/new", data={"csrf_token": _csrf(c), "title": "Form item", "type": "document", "content": "hello",
                                   "integrity": "1", "view_cap": "2", "expires_hours": "", })
    assert r.status_code == 302
    with app.app_context():
        row = db.query_one("SELECT * FROM items WHERE title='Form item'")
    assert row["view_cap"] == 2 and row["classification"] == 1


def test_html_create_bad_input_rerenders_form_with_400(seeded):
    app = seeded(True)
    c = _form_login(app, "internal_user")
    r = c.post("/items/new", data={"csrf_token": _csrf(c), "title": "x", "view_cap": "abc"})
    assert r.status_code == 400 and b"whole number" in r.data and b'action="/items/new"' in r.data


def test_create_below_own_clearance_is_denied_in_secure_mode(seeded):
    app = seeded(True)
    c = _form_login(app, "secret_user")
    r = c.post("/items/new", data={"csrf_token": _csrf(c), "title": "leak", "classification": "0", "content": "k"})
    assert r.status_code == 403                                 # check_create: no write-down at creation


def test_revoke_owner_or_officer_only_and_item_disappears(seeded):
    app = seeded(True)
    with app.app_context():
        owner = db.get_item(2)["owner_id"]
    # a user who is neither owner nor officer
    c = _form_login(app, "conf_user")
    assert c.post("/items/2/revoke", data={"csrf_token": _csrf(c)}).status_code == 403
    o = _form_login(app, "officer")
    r = o.post("/items/2/revoke", data={"csrf_token": _csrf(o)})
    # officer needs need-to-know too: either allowed (302) or cleanly denied (403), never a 500
    assert r.status_code in (302, 403)
    if r.status_code == 302:
        with app.app_context():
            assert db.get_item(2)["revoked"] == 1
    assert isinstance(owner, int)


def test_revoke_requires_csrf(seeded):
    app = seeded(True)
    o = _form_login(app, "officer")
    assert o.post("/items/2/revoke", data={}).status_code in (400, 403)


def test_search_page_vulnerable_shows_sql_and_secure_hides_it(seeded):
    v = _form_login(seeded(False), "public_user")
    page = v.get("/search?q=a%27").data
    assert b"SQL error" in page or b"Query run" in page
    s = _form_login(seeded(True), "public_user")
    page = s.get("/search?q=a%27").data
    assert b"Query run" not in page and s.get("/search?q=a%27").status_code == 200


def test_search_json_and_old_url_still_work(seeded):
    app = seeded(True)
    c, _ = login(app, "internal_user")
    for path in ("/items/search?q=memo", "/search?q=memo"):
        r = c.get(path, headers={"Accept": "application/json"})
        assert r.status_code == 200 and any("memo" in i["title"].lower() for i in r.get_json()["items"])


def test_dashboard_buttons_follow_the_rules(seeded):
    app = seeded(True)
    off = _form_login(app, "officer").get("/dashboard").data
    assert b"Declassify" in off
    usr = _form_login(app, "internal_user").get("/dashboard").data
    assert b"Declassify" not in usr


def test_audit_checkpoint_and_security_headers(seeded):
    app = seeded(True)
    with app.app_context():
        from app.audit.chain import log_event
        for i in range(5):
            log_event(1, "VIEW", i, "OK", "x")
    a = _form_login(app, "admin")
    r = a.get("/audit/checkpoint")
    assert r.status_code == 200 and r.headers["X-Content-Type-Options"] == "nosniff"
    assert a.get("/audit/").status_code == 200
    assert _form_login(app, "public_user").get("/audit/").status_code == 403


# ---------------------------------------------------------------- UI regression tests (post-review)
import re


def test_dashboard_declassify_form_sends_the_selected_level(seeded):
    """The form used to post `level` while the route read `classification` (default 0), so every
    declassification silently dropped the item to Public."""
    app = seeded(True)
    o = _form_login(app, "officer")
    page = o.get("/dashboard").data.decode()
    assert 'name="classification"' in page and 'name="level"' not in page
    assert 'action="/items/3/declassify"' in page
    r = o.post("/items/3/declassify", data={"csrf_token": _csrf(o), "classification": "1"})
    assert r.status_code == 302
    with app.app_context():
        assert db.get_item(3)["classification"] == 1
        assert db.get_item(3)["revoked"] == 0


def test_declassify_accepts_legacy_level_field_and_rejects_missing_level(seeded):
    app = seeded(True)
    o = _form_login(app, "officer")
    r = o.post("/items/3/declassify", data={"csrf_token": _csrf(o)})
    assert r.status_code == 400
    with app.app_context():
        assert db.get_item(3)["classification"] == 2          # unchanged
    r = o.post("/items/3/declassify", data={"csrf_token": _csrf(o), "level": "1"})
    assert r.status_code == 302
    with app.app_context():
        assert db.get_item(3)["classification"] == 1


def test_dashboard_hides_above_clearance_items_in_vulnerable_mode(seeded):
    """UI-only protection story: the list is filtered in both modes, the URL still works in mode 0."""
    app = seeded(False)
    c = _form_login(app, "public_user")
    dash = c.get("/dashboard").data
    assert b"Master API key" not in dash and b"Threat assessment" not in dash
    assert b"Office hours notice" in dash
    assert c.get("/items/4").status_code == 200              # IDOR still succeeds in vulnerable mode


def test_denied_html_page_is_generic_and_does_not_leak_classification(seeded):
    app = seeded(True)
    c = _form_login(app, "public_user")
    r = c.get("/items/4")
    assert r.status_code == 403
    body = r.data.decode()
    assert "Access denied" in body and "classification" not in body and "no read-up" not in body
    # the API/demo keeps the detailed reason, and the audit log has it too
    j = c.get("/items/4", headers={"Accept": "application/json"})
    assert j.status_code == 403 and "no read-up" in j.get_json()["error"]
    with app.app_context():
        row = db.query_one("SELECT detail FROM audit_log WHERE action='VIEW_DENIED' ORDER BY id DESC LIMIT 1")
    assert row and "no read-up" in row["detail"]


def test_404_uses_the_error_page(seeded):
    app = seeded(True)
    c = _form_login(app, "internal_user")
    r = c.get("/definitely-not-a-page")
    assert r.status_code == 404
    body = r.data.decode()
    assert "Page not found" in body and "Back to the dashboard" in body and "style.css" in body


def test_forbidden_role_page_uses_the_error_page(seeded):
    app = seeded(True)
    c = _form_login(app, "internal_user")
    r = c.get("/admin")
    assert r.status_code == 403 and "Access denied" in r.data.decode()


def test_login_page_uses_shared_styles_and_shows_demo_accounts(seeded):
    app = seeded(False)
    r = app.test_client().get("/login")
    body = r.data.decode()
    assert r.status_code == 200
    assert "style.css" in body and "Demo@12345" in body
    assert "SECURE_MODE=0" in body                              # warning banner on the login page too


def test_item_view_has_edit_control_but_not_revoke_for_non_owner(seeded):
    app = seeded(True)
    c = _form_login(app, "internal_user")                      # can edit item 2, does not own it
    page = c.get("/items/2").data.decode()
    assert 'href="/items/2/edit"' in page
    assert 'action="/items/2/revoke"' not in page
    # revoking from the dashboard asks for confirmation
    dash = c.get("/dashboard").data.decode()
    assert "confirm(" in dash or 'action="/items/2/revoke"' not in dash


def test_admin_can_add_a_department_from_the_console(seeded):
    app = seeded(True)
    a = _form_login(app, "admin")
    page = a.get("/admin").data.decode()
    assert 'action="/admin/departments"' in page
    r = a.post("/admin/departments", data={"csrf_token": _csrf(a), "name": "Legal"})
    assert r.status_code == 302
    with app.app_context():
        assert any(d["name"] == "Legal" for d in db.list_departments())


def test_dashboard_shell_has_sidebar_stat_tiles_and_theme_toggle(seeded):
    app = seeded(True)
    c = _form_login(app, "internal_user")
    body = c.get("/dashboard").data.decode()
    assert 'class="sidebar"' in body and 'href="/dashboard"' in body
    for label in ("Items you can open", "Your items", "Views used", "Denied attempts",
                  "Your access", "Security posture", "Recent activity"):
        assert label in body, label
    assert 'id="theme-toggle"' in body and "app.js" in body and "hv-theme" in body
    assert "Admin console" not in body and "Audit log" not in body   # role-gated navigation


def test_role_gated_navigation_and_denied_counter(seeded):
    app = seeded(True)
    officer = _form_login(app, "officer").get("/dashboard").data.decode()
    assert "Audit log" in officer and "Admin console" not in officer
    admin = _form_login(app, "admin").get("/dashboard").data.decode()
    assert "Audit log" in admin and "Admin console" in admin

    public = _form_login(app, "public_user")
    assert public.get("/items/4").status_code == 403              # recorded denial
    dash = public.get("/dashboard").data.decode()
    import re
    m = re.search(r"Denied attempts.*?<strong>(\d+)</strong>", dash, re.S)
    assert m and int(m.group(1)) >= 1


def test_public_user_is_read_only_and_pointed_to_admin(seeded):
    for secure in (True, False):
        app = seeded(secure)
        c = _form_login(app, "public_user")
        dash = c.get("/dashboard").data.decode()
        assert 'href="/items/new"' not in dash and "New item" not in dash
        assert "Read-only account" in dash and "administrator" in dash
        page = c.get("/items/new")
        assert page.status_code == 403 and "administrator" in page.data.decode()
        r = c.post("/items/new", data={"csrf_token": _csrf(c), "title": "nope", "content": "x"})
        assert r.status_code == 403
        with app.app_context():
            row = db.query_one("SELECT result FROM audit_log WHERE action='CREATE' ORDER BY id DESC LIMIT 1")
            assert row and row["result"] == "DENIED"
