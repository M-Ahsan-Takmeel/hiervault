# Merge notes: Ahsan's backend + the integration-fixed project

Base: the fixed project (`hiervault_fixed.zip`). Taken from Ahsan's own backend:

- `app/access/policy.py` - his rule engine (`Decision`, `check_access`, `check_create`, `check_declassify_target`,
  `check_revoke`, admin checks). One addition: `check_access` returns allowed when SECURE_MODE=0 (contract in
  `docs/interfaces.md`), and the "no session" reason now says "no valid session".
- All templates and `static/style.css` (his UI), plus `item_new.html`, `item_edit.html`, `search.html`.
- Routes he had that the fixed project lacked: `GET /items/new`, `GET /items/<id>/edit`, `POST /items/<id>/revoke`,
  `GET /search` (the old `/items/search` JSON URL still works), `/audit/`, `/audit/checkpoint`.
- Create form fields `view_cap` and `expires_hours`; creation now goes through `policy.check_create`.
- Security headers and the `ts` template filter; his unit tests (`tests/test_policy_ahsan.py`).

Kept from the fixed project: app factory fixes (`db.init_app`, auto table creation, flag parsing, key fail-fast),
JSON + form request bodies, API view-cap consumption, `service.declassify_item` (re-seals the ciphertext),
admin validation and promotion caps, documented audit action names.

Behaviour change to be aware of: in secure mode an item must be created at the creator's own clearance level
(`check_create`); creating below your clearance is denied as a write-down.
