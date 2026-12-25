# Brief: Kundi, Database, audit log & UI
You own the stored data (SQLite schema and helpers), the tamper-evident audit log, the web UI,
and the seed script. Item encryption lives in Ahsan's `app/crypto.py` and only calls your
`db.get_item_row` for full rows.

## Files
`app/schema.sql`, `app/db.py`, `app/audit.py`, all `app/templates/*` and `app/static/*` (UI), `demo/seed.py`; `tests/test_crypto.py`/`tests/test_audit.py` are in Amina's test layer

## Tasks
1. **Database (Days 1-3, others are waiting on this):** create tables from `schema.sql`, write every `db.*` function listed under "Kundi provides" in `docs/interfaces.md`. `consume_view` must be one atomic SQL UPDATE.
2. **Seed script:** departments, one user per clearance level and role (user, admin, officer), different integrity levels, and sample items. Everyone uses this to test.
3. **Encryption hand-off (A02/A08):** encryption now lives in `app/crypto.py`, owned by Ahsan: random AES-256-GCM key per item, wrapped by `MASTER_KEY` from `.env`, with `item_id` and `classification` bound as GCM associated data. Your `db.py` keeps ciphertext columns hidden from route code: only `db.get_item_row` exposes them to `app/crypto.py`.
4. **Vulnerable mode:** store plaintext in `ciphertext` column, no key (implemented in Ahsan's `app/crypto.py`; keep `db.consume_view`/`db.list_items` working for both modes).
5. **Audit log (A09):** `log_event` with `prev_hash` chain (SHA-256 first), `verify_chain` returning the first broken id.
6. **Original contribution:** upgrade the chain to a key-evolving HMAC chain: `Tag_i = HMAC(K_i, entry_i || Tag_{i-1})`, then `K_{i+1} = SHA256(K_i || "ratchet")` and delete `K_i`. Add checkpoint export (latest tag saved outside the DB) to detect truncation.
7. **Vulnerable mode for the log:** no chain, rows editable.
8. **UI:** `app/templates/*`, `app/static/style.css`, `app/static/app.js` — dark-first responsive pages, light/dark theme persisted in `localStorage`, role-gated sidebar, accessible feedback regions and mobile drawer.

## You are done when
Editing one DB byte of an item makes decrypt fail; deleting or editing an audit row makes `verify_chain` report it; plaintext is visible only when `SECURE_MODE=0`; every page renders for every role in both modes and the UI controls stay usable on narrow/mobile screens.

## You depend on / who depends on you
Depends on: nobody for the database (start immediately). Amina and Ahsan depend on your `db.py` first. Your templates consume context supplied by Ahsan's routes and `create_app()` (`user`, `secure_mode`, `can_create`).
