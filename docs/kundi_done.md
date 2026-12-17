# Kundi's part - status: implemented and tested

## What is written and working
- `app/db.py` - full database layer: users, departments, items (metadata vs full row kept separate,
  per docs/interfaces.md), atomic `consume_view`, parameterized and vulnerable search variants
- `app/vault/crypto.py` - envelope AES-256-GCM encryption, MASTER_KEY-wrapped per-item key,
  item_id + classification bound as AAD; `DecryptionError` on any tamper
- `app/vault/service.py` - `save_item`, `load_item_plaintext`, `update_item_content`
- `app/audit/chain.py` - no chain in vulnerable mode; in secure mode the **original contribution**:
  key-evolving HMAC chain. The server keeps only the CURRENT key in `<db>.auditkey` and overwrites it
  after every entry (K_{i+1} = SHA256(K_i || "ratchet")); verification replays from the auditor's
  AUDIT_SEED. Truncation is caught by the key counter and by checkpoints (`<db>.checkpoint`).
  (Review fix: the first version re-derived every K_i from AUDIT_SEED on each call and deleted nothing,
  so it was not forward-secure.)
- `app/audit/routes.py`, `app/audit/__init__.py` - `/audit/verify` endpoint
- `demo/seed.py` - real seed data (6 users across every clearance/integrity/role combination, 5 items)
- `demo/02_plaintext_db.py`, `demo/05_audit_tamper.py` - runnable attack demos, both modes
- `tests/test_crypto.py`, `tests/test_audit.py`, `tests/kundi_conftest.py` - **22 tests, all passing**
- `app/__init__.py` - minimally wired (shared file) so the whole thing runs as a real Flask app:
  registers `auth`, `audit` and the (currently empty) `vault` blueprint, loads `MASTER_KEY`/`AUDIT_SEED`

## Full suite
All of Amina's and Kundi's work together: **260 tests passing** (`PYTHONPATH=. pytest tests/ -q`).

## Still needed from Ahsan
`app/access/policy.py` (`check_access`), `app/vault/routes.py` (the actual item routes, using
`service.save_item/load_item_plaintext/update_item_content` and `db.consume_view`), admin routes,
and templates. Nothing in Kundi's or Amina's layers needs to change once those exist - they were
built strictly against `docs/interfaces.md`.

## Run it yourself
```
pip install -r requirements.txt
cp .env.example .env     # set MASTER_KEY: python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
PYTHONPATH=. python demo/seed.py            # creates hiervault.db with real users/items
PYTHONPATH=. pytest tests/ -q               # 260 passed
PYTHONPATH=. python demo/02_plaintext_db.py
PYTHONPATH=. python demo/05_audit_tamper.py
```
