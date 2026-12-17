# Brief: Kundi, Database layer
You own everything that stores or reads data, including encryption and the audit log.

## Files
`app/schema.sql`, `app/db.py`, `app/vault/crypto.py`, `app/vault/service.py`, `app/audit/chain.py`, `demo/seed.py`, `tests/test_crypto.py`, `tests/test_audit.py`

## Tasks
1. **Database (Days 1-3, others are waiting on this):** create tables from `schema.sql`, write every `db.*` function listed under "Kundi provides" in `docs/interfaces.md`. `consume_view` must be one atomic SQL UPDATE.
2. **Seed script:** departments, one user per clearance level and role (user, admin, officer), different integrity levels, and sample items. Everyone uses this to test.
3. **Encryption (A02/A08):** envelope encryption. Random AES-256-GCM key per item, wrapped by `MASTER_KEY` from `.env`. Bind `item_id` and `classification` as GCM associated data. `save_item`, `load_item_plaintext`, `update_item_content` in `service.py`. Wrong or tampered data raises `DecryptionError`.
4. **Vulnerable mode:** store plaintext in `ciphertext` column, no key.
5. **Audit log (A09):** `log_event` with `prev_hash` chain (SHA-256 first), `verify_chain` returning the first broken id.
6. **Original contribution:** upgrade the chain to a key-evolving HMAC chain: `Tag_i = HMAC(K_i, entry_i || Tag_{i-1})`, then `K_{i+1} = SHA256(K_i || "ratchet")` and delete `K_i`. Add checkpoint export (latest tag saved outside the DB) to detect truncation.
7. **Vulnerable mode for the log:** no chain, rows editable.

## You are done when
Editing one DB byte of an item makes decrypt fail; deleting or editing an audit row makes `verify_chain` report it; plaintext is visible only when `SECURE_MODE=0`.

## You depend on / who depends on you
Depends on: nobody (start immediately). Amina and Ahsan depend on your `db.py` first. Do that before anything else.
