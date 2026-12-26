# Backend layer notes (Ahsan)

## Run the final merged code
    python run.py                          # after filling .env and optionally `python demo/seed.py`
    pytest -q                              # full suite: 284 tests
    python demo/01_idor.py                 # ... through demo/07_replay.py in both modes
The early `dev_stubs/` scaffolding was removed once the real modules were merged.

## What I assumed about your parts (please confirm or tell me to change)
Kundi
- `log_event` and `verify_chain` are in `app/audit.py`; I call `audit.log_event(...)`. The `/audit/checkpoint` route in `app/audit.py` serves the newest checkpoint (404 until one exists).
- `crypto.update_item_content(id, bytes)` re-encrypts using the CURRENT `classification` in the row. Declassify needs that: I decrypt, change the label, re-encrypt (and roll the label back if re-encryption fails). A `crypto.declassify_item(id, level)` would be cleaner.
- `view_cap` is `NULL` for "no cap". `consume_view` is the only thing that increments `views`.
- I change `items.revoked`, `items.classification`, `users.clearance`, `users.department_id` with `db.execute(...)`.
- `db.init_db()` is only called when the database file does not exist yet.
Amina
- `app/auth.py` exposes the blueprint as `bp` (with `/login`, `/logout`), plus `current_user`, `login_required`, `role_required`.
- `csrf_protect` is a decorator (checks POST only), the form field is `csrf_token`, and `{{ csrf_token() }}` is a template global (register it with `bp.app_context_processor`).
- `/logout` accepts POST (my nav button posts it with a CSRF token).
- On API routes I use `@login_required` then `@require_signed`.

## URLs for the attack scripts (demo/01..07)
| Attack | Request | Vulnerable (SECURE_MODE=0) | Secure (SECURE_MODE=1) |
|---|---|---|---|
| 01 IDOR | `GET /items/<id>` as a low-clearance user | 200 with content | 403, `VIEW_DENIED` logged with the reason |
| 03 SQLi (search) | `GET /search?q=<payload>` | string-built SQL, rows unfiltered, UNION leaks `users` | input validated (400), parameterized, results filtered by the access rules |
| 06 Biba | `GET/POST /items/<id>/edit` (field `content`) | allowed | 403, `EDIT_DENIED` |
| 07 replay | `GET /api/items/<id>`, `/api/items/<id>/download` | no signature needed | `@require_signed` (Amina) |
Other: `POST /items/new`, `POST /items/<id>/declassify` (accepts `classification` or `level`), `POST /items/<id>/revoke`, `GET /dashboard`, `/admin/`, `/audit/`, `/audit/verify`, `/audit/checkpoint`.

## Rules (all in `app/access.py`, in this order, first failure denies)
1. only an officer can declassify  2. no read-up  3. need-to-know (department or a `grants` row)  4. not revoked, not expired, view cap (view/download only)  5. no write-down (edit)  6. Biba no write-up (edit)
Admin has no bypass. Admin console: no self-change, promotion capped at the admin's own clearance/integrity, cannot manage users above their own clearance. Create: classification = your clearance, your department, integrity <= yours. Public-clearance accounts cannot create items in either mode; secure mode also denies direct edit/revoke (`check_access("edit")`, `check_revoke`).
In SECURE_MODE=0 most routes skip these checks (`check_access` in `app/access.py` is the one decision point), but creation remains blocked for Public accounts and the dashboard list is still filtered: that is the "protection only in the UI" weakness. Direct edit/revoke requests in vulnerable mode bypass policy.
