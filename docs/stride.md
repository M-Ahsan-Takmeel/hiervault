# OWNER: Amina (Security + Testing layer)
# STRIDE analysis - HierVault

## Assets
- User credentials and sessions
- Item content (documents and secrets), at classification levels 0-3
- The audit log itself (its integrity is an asset, not just its content)
- The master key (`MASTER_KEY`) and per-item data keys

## Attackers considered
- An unauthenticated outsider on the network
- A low-clearance, authenticated insider (curious or malicious employee)
- An attacker who has stolen a copy of the database file
- An attacker who has captured network traffic (a valid request) but has no credentials

## Threats, by STRIDE category

| Category | Threat in HierVault | Mitigation (secure mode) | Demo |
|---|---|---|---|
| **S**poofing | Logging in as someone else via a stolen/replayed session, or via SQL injection | Hashed session ids, Argon2 passwords, parameterized queries | `03_sqli.py` |
| **T**ampering | Editing an item's content or classification directly in the database; replaying a captured API request | AES-256-GCM with item id + classification as AAD; HMAC-signed, nonce-protected API requests | `02_plaintext_db.py`, `07_replay.py` |
| **R**epudiation | A user denies having viewed/edited an item; an attacker edits or deletes audit rows to hide an action | Every access decision (allowed or denied) is logged; the key-evolving HMAC chain (only the current key is kept; each key is overwritten after use) makes entries sealed in the past unforgeable by someone who steals the server's key state later | `05_audit_tamper.py` |
| **I**nformation disclosure | Reading a secret item by guessing its id (IDOR); reading the database file directly; leaking data through verbose errors | `check_access` (no-read-up, need-to-know) on every route; envelope encryption; generic error messages in secure mode | `01_idor.py`, `02_plaintext_db.py` |
| **D**enial of service | Locking out legitimate accounts via repeated bad logins against them; filling the nonce table | Lockout is time-limited (5 minutes) rather than permanent; rate limiting slows large-scale attempts; old nonces are purged | `04_bruteforce.py` |
| **E**levation of privilege | A low-integrity user corrupting a high-integrity record; a user granting themselves a higher clearance; a non-officer declassifying an item | Biba no-write-up; admins can only grant a clearance up to their own; only the `officer` role can declassify | `06_biba_write_up.py` |

## Residual risks (not fully solved by this prototype)
- `MASTER_KEY` lives in an environment variable; a full compromise of the running server exposes it. This is acceptable for a class prototype but would need a hardware security module or a KMS in production.
- Rate limiting is in-memory and per-process; it resets if the app restarts and would not scale across multiple server instances without a shared store (e.g. Redis).
- The lockout policy reveals that a username exists (a locked account responds differently from an unknown one). This is a deliberate usability/security trade-off, noted in `app/auth/routes.py`.
- The audit chain's forward security holds only if `AUDIT_SEED` is NOT available to the attacker. The server needs the seed only to start the chain (and to rebuild a lost key-state file); verification needs it too, via `verify_chain(seed=...)`. In the class demo the seed stays in `.env`, so an attacker who reads `.env` could re-derive every key and forge the whole history. For real forward security, give the seed to the auditor, remove it from the server after the first start, and verify with the auditor's copy.
- The audit key state file (`<db>.auditkey`) and checkpoint file (`<db>.checkpoint`) sit next to the database by default. An attacker with write access to that directory can delete them; keep the checkpoint on separate append-only storage (`AUDIT_CHECKPOINT_PATH`) for real use. Only one server process may write the audit log (a single lock protects threads, not multiple worker processes).
- Replay protection signs `PATH?QUERY` (stricter than the PATH in `docs/interfaces.md`), so a client must sign the exact URL it requests.
