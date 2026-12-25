# Ahsan's part - status: implemented and tested

Owner of the **backend routes, authorization policy, and encryption** layer.

## What is written and working (after the 9-file consolidation)
- `app/__init__.py` - `create_app()` factory: config validation, database registration, blueprints
  (`auth`, `audit`, `vault`, `access`), template context (`user`, `secure_mode`, `can_create`),
  timestamp filter, oversized row-id guard, security headers (`Cache-Control: no-store`), and
  generic HTML/JSON error handlers.
- `app/config.py` - shared constants: clearance/classification levels 0-3, integrity levels 0-2,
  roles, item types, display names.
- `app/access.py` - the rule engine plus admin console routes:
  `check_access`, `check_create`, `check_revoke`, `check_declassify_target`, `can_create_items`,
  admin-cap checks; `/admin`, `/admin/users`, clearance/department changes, department creation,
  and `/items/<id>/declassify`.
- `app/vault.py` - `/dashboard`, `/search` (and `/items/search`), create/view/edit/download items,
  revoke, and the signed `/api/items/<id>` + `/api/items/<id>/download` mirrors. Delivery routes
  share `serve_authorized_item()` so HTML, download, and API enforce the same rules and view budget.
- `app/crypto.py` - AES-256-GCM envelope encryption (`encrypt_item`, `decrypt_item`, `item_aad`),
  key validation (`decode_master_key`), and the transactional sealing service (`save_item`,
  `load_item_plaintext`, `update_item_content`, `declassify_item`).
- `tests/test_policy.py`, `tests/test_policy_ahsan.py` - unit tests for every access rule.

UI templates and static assets are owned by Kundi; the audit chain and database helpers are Kundi's.

## Full suite
**283 tests passing** across all three layers (`pytest tests/ -q`; see `VIVA.md` for the final guide).

## Demos unblocked by this layer
`demo/01_idor.py` and `demo/06_biba_write_up.py` run end to end against the real routes. All 7
attack demos work in both modes.

## Run the whole app
```
pip install -r requirements.txt
cp .env.example .env     # generate/set MASTER_KEY, SECRET_KEY and AUDIT_SEED (commands in README)
python demo/seed.py      # creates hiervault.db with demo users/items
python run.py            # visit http://127.0.0.1:5000, log in as e.g. secret_user / Demo@12345
```
