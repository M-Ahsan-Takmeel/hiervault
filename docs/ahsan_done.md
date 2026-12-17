# Ahsan's part - status: implemented and tested

## What is written and working
- `app/access/policy.py` - `check_access`, the full rule engine: no-read-up, need-to-know
  (department or grant), item policies (revoked, expired, view cap), no-write-down, Biba
  no-write-up, officer-only declassify. 24 tests, all passing.
- `app/access/admin_routes.py` - create users (with a promotion cap: an admin cannot grant a
  clearance above their own), change clearance/department, create departments, declassify an item
- `app/vault/routes.py` - dashboard, search (parameterized vs string-built per SECURE_MODE),
  create/view/edit/download items, plus the `/api/items/...` mirrors used by the replay-protection demo
- `app/templates/*.html`, `app/static/style.css` - all pages, light/dark aware
- `app/__init__.py` - now registers every blueprint (auth, audit, vault, access) and a `/` redirect
- `tests/test_policy.py` - 24 tests for every access rule

## Full suite
**260 tests passing** across all three layers (`PYTHONPATH=. pytest tests/ -q`).

## Demos unblocked by this layer
`demo/01_idor.py` and `demo/06_biba_write_up.py` now run end to end (both needed `check_access`
to exist). All 7 attack demos work in both modes.

## Run the whole app
```
pip install -r requirements.txt
cp .env.example .env     # set MASTER_KEY (command is in the file)
python demo/seed.py                  # creates hiervault.db with demo users/items
python run.py           # visit http://127.0.0.1:5000, log in as e.g. secret_user / Demo@12345
```
