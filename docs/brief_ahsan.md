# Brief: Ahsan, Backend layer
You own the app skeleton, the access rules, the routes and the pages.

## Files
`app/__init__.py`, `app/access/*`, `app/vault/routes.py`, `app/audit/routes.py`, `app/templates/*` (except `login.html`), `app/static/*`, `tests/test_policy.py`

## Tasks
1. **App skeleton (Day 1-2):** the app factory registers blueprints `auth`, `access`, `vault`, `audit` and initializes the DB. Everyone must be able to run `python run.py`.
2. **Access engine (A01):** `check_access(user, item, action)` applying rules in this order, first failure denies and returns a clear reason: no read-up, need-to-know (same department or a row in `grants`), item policies (not revoked, not expired, view cap), no write-down, Biba no write-up. Plus: users cannot change their own clearance/department; promotions capped at the granter's level; only an `officer` can declassify; an `admin` cannot read items above own clearance.
3. **Vault routes:** create, view, edit, download. Flow: `login_required` -> `check_access` -> for view `db.consume_view` -> `service` -> `audit.log_event`. Log denied attempts too (`VIEW_DENIED` etc.).
4. **API routes for replay demo:** `GET /api/items/<id>` and `GET /api/items/<id>/download`, decorated with Amina's `@require_signed`.
5. **Item search route:** parameterized SQL when `SECURE_MODE`, string-built SQL when not.
6. **Admin console:** create users (call `hash_password` and `db.create_user`), change clearance and department, view audit page (`/audit/verify` calls `audit.verify_chain`). Log each admin action.
7. **Pages and styling:** base layout, dashboard (show only items the user may see), item page, admin page.
8. **Vulnerable mode:** no `check_access` call, so the item ID in the URL opens anything.

## You are done when
A low-clearance user changing the item ID in the URL gets denied and logged in secure mode, and succeeds in vulnerable mode.

## You depend on / who depends on you
Depends on: Kundi's `db.py`, Amina's `current_user()` (use a fake until ready). Amina's attack demos depend on your routes.
