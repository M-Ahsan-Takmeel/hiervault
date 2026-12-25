# Brief: Ahsan, Backend, access control & encryption
You own the app skeleton, the access rules, the vault/admin routes and item encryption. Kundi owns the UI templates/static files and the audit chain.

## Files
`app/__init__.py`, `app/config.py` (shared constants), `app/access.py`, `app/vault.py`, `app/crypto.py`, `tests/test_policy.py`, `tests/test_policy_ahsan.py` (templates/static are Kundi's UI; `app/audit.py` is Kundi's)

## Tasks
1. **App skeleton (Day 1-2):** the app factory registers blueprints `auth`, `access`, `vault`, `audit` and initializes the DB. Everyone must be able to run `python run.py`.
2. **Access engine (A01):** `access.check_access(user, item, action)` applying rules in this order, first failure denies and returns a clear reason: no read-up, need-to-know (same department or a row in `grants`), item policies (not revoked, not expired, view cap), no write-down, Biba no write-up. Plus: users cannot change their own clearance/department; promotions capped at the granter's level; only an `officer` can declassify; an `admin` cannot read items above own clearance.
3. **Vault routes:** create, view, edit, download. Flow: `login_required` -> `check_access` -> for view `db.consume_view` -> `crypto` -> `audit.log_event`. Log denied attempts too (`VIEW_DENIED` etc.).
4. **API routes for replay demo:** `GET /api/items/<id>` and `GET /api/items/<id>/download`, decorated with Amina's `@require_signed`.
5. **Item search route:** parameterized SQL when `SECURE_MODE`, string-built SQL when not.
6. **Admin console:** create users (call `hash_password` and `db.create_user`), change clearance and department, view audit page (`/audit/verify` calls `audit.verify_chain`). Log each admin action.
7. **Encryption (A02/A08, moved to this layer):** AES-256-GCM envelope encryption in `app/crypto.py`: per-item random 256-bit data key wrapped by `MASTER_KEY`, `item_id` + `classification` as GCM associated data (AAD), and transactional sealing/updating/declassification. `SECURE_MODE=0` stores plaintext.
8. **Vulnerable mode:** `check_access` allows when `SECURE_MODE=0`, so the item ID in the URL opens anything (the dashboard list still stays filtered via `ignore_mode=True`).

## You are done when
A low-clearance user changing the item ID in the URL gets denied and logged in secure mode, and succeeds in vulnerable mode; a modified ciphertext or classification fails its GCM tag check.

## You depend on / who depends on you
Depends on: Kundi's `db.py`, Amina's `current_user()` (use a fake until ready). Amina's attack demos depend on your routes. Kundi's templates render the data your routes provide.
