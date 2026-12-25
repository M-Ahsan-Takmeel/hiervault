# Kundi's part - status: implemented and tested

Owner of the **database, audit chain, and UI**.

## What is written and working (after the 9-file consolidation)
- `app/schema.sql` - tables for departments, users, sessions, items, grants, audit log, nonces.
- `app/db.py` - SQLite connection management and helpers: users/departments/items metadata,
  parameterized and intentionally vulnerable search variants, atomic `consume_view`, revoke,
  grants. Full item rows (with ciphertext columns) are exposed only to `app/crypto.py`.
- `app/audit.py` - audit chain plus `/audit/`, `/audit/verify`, `/audit/checkpoint`. In secure mode
  the **original contribution**: key-evolving HMAC chain. The server keeps only the CURRENT key in
  `<db>.auditkey` and overwrites it after every entry (`K_{i+1} = SHA256(K_i || "ratchet")`);
  verification replays from the auditor's `AUDIT_SEED`. Truncation is caught by the key counter and
  by checkpoints (`<db>.checkpoint`).
- `app/templates/*.html`, `app/static/style.css`, `app/static/app.js` - dark-first responsive UI,
  light/dark theme persisted in `localStorage`, role-gated sidebar, mobile drawer with `inert` and
  Escape/backdrop close, cards/tables, accessible status/alert regions, offline-compatible assets
  (no external CDNs). Template context uses `user`; loops have descriptive names.
- `demo/seed.py` - 6 users covering clearances/roles/integrity and 5 items; every account gets its
  own Argon2id salt even with the shared classroom password.

## Full suite
**283 tests passing** (`pytest tests/ -q`; see `VIVA.md` for the final guide).

## Hand-off note
Encryption moved to Ahsan in the final ownership split; it lives in `app/crypto.py` and uses
`db.get_item_row` for full rows. `app/vault.py` owns the item routes and calls `db.consume_view`.

## Run it yourself
```
pip install -r requirements.txt
cp .env.example .env     # set MASTER_KEY, SECRET_KEY and AUDIT_SEED (secure mode fails fast if missing)
python demo/seed.py      # creates hiervault.db with real users/items
pytest tests/ -q         # 283 passed
python demo/02_plaintext_db.py
python demo/05_audit_tamper.py
```
