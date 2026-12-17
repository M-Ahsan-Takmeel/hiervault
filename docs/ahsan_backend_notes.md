# Backend layer notes (Ahsan)

## Run it before Kundi's and Amina's code exists
    python dev_stubs/run_dev.py            # SECURE_MODE=0 or 1 in env; users alice/bob/zain/hina/omar/root/clerk, password: pass
    python dev_stubs/smoke_test.py         # end-to-end checks in both modes
    pytest tests/test_policy.py            # access-rule unit tests (no DB needed)
`dev_stubs/` only fills in names that are still missing, so real code is used automatically as soon as it exists. Delete the folder when everything is merged.

## What I assumed about your parts (please confirm or tell me to change)
Kundi
- `log_event` and `verify_chain` are in `app/audit/chain.py`; I call `chain.log_event(...)`. Optional: `chain.export_checkpoint()` returning text (used by `/audit/checkpoint`, 404 until it exists).
- `service.update_item_content(id, bytes)` re-encrypts using the CURRENT `classification` in the row. Declassify needs that: I decrypt, change the label, re-encrypt (and roll the label back if re-encryption fails). A `service.set_classification(id, level)` would be cleaner.
- `view_cap` is `NULL` for "no cap". `consume_view` is the only thing that increments `views`.
- I change `items.revoked`, `items.classification`, `users.clearance`, `users.department_id` with `db.execute(...)`.
- `db.init_db()` is only called when the database file does not exist yet.
Amina
- `app/auth/__init__.py` exposes the blueprint as `bp` (with `/login`, `/logout`), plus `current_user`, `login_required`, `role_required`.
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
Other: `POST /items/new`, `POST /items/<id>/declassify` (field `level`), `POST /items/<id>/revoke`, `GET /dashboard`, `/admin/`, `/audit/`, `/audit/verify`, `/audit/checkpoint`.

## Rules (all in `app/access/policy.py`, in this order, first failure denies)
1. only an officer can declassify  2. no read-up  3. need-to-know (department or a `grants` row)  4. not revoked, not expired, view cap (view/download only)  5. no write-down (edit)  6. Biba no write-up (edit)
Admin has no bypass. Admin console: no self-change, promotion capped at the admin's own clearance/integrity, cannot manage users above their own clearance. Create: classification = your clearance, your department, integrity <= yours.
In SECURE_MODE=0 the routes skip these checks (`_authorize` in `vault/routes.py` is the one switch), but the dashboard list is still filtered: that is the "protection only in the UI" weakness.
