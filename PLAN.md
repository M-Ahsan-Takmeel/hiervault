# HierVault Project Plan (split by layer)

## Who does what
| Member | Layer | Files / folders |
|---|---|---|
| **Kundi** | **Database layer**: everything that touches stored data | `app/schema.sql`, `app/db.py`, `demo/seed.py`, `app/vault/crypto.py` (encryption), `app/audit/chain.py` (audit log + forward-secure chain) |
| **Ahsan** | **Backend layer**: the app logic and pages | `app/__init__.py`, `app/access/` (rule engine + admin), `app/vault/routes.py`, `app/audit/routes.py`, `app/templates/`, `app/static/` |
| **Amina** | **Security + testing layer**: login, replay, attacks | `app/auth/`, `app/security/` (replay, CSRF), `demo/01..07` attack scripts, `tests/test_auth_replay.py`, `docs/` (STRIDE, demo script) |

Original contributions: **Replay protection** (Amina) and **Key-evolving HMAC audit chain** (Kundi).

## The only thing you must agree on together (Day 1)
1. Table columns in `app/schema.sql`
2. The 6 shared functions in `docs/interfaces.md`
After that, each person works alone in their own files.

## Order of work
**Step 1, everyone (Day 1-2):** create repo, one branch each, agree on schema + interfaces.

**Step 2, build (in parallel)**
- [x] Kundi: create tables + `db.py` helpers; `encrypt_item/decrypt_item`; `log_event` with normal hash chain; seed script -- DONE, see docs/kundi_done.md
- [x] Ahsan: app factory, `check_access` (all rules), vault + admin routes, templates -- DONE, see docs/ahsan_done.md
- [x] Amina: register/login, Argon2, sessions, lockout, rate limit, CSRF -- DONE, see docs/amina_done.md

**Step 3, vulnerable mode:** each person adds the weak `SECURE_MODE=0` behaviour for their own part (no access checks, plaintext, string-built SQL, no lockout, editable log, no Biba).

**Step 4, attacks + originals**
- [x] Amina: attack scripts 01 to 07 + replay protection (nonce, timestamp, HMAC) -- DONE
- [x] Kundi: upgrade audit log to key-evolving HMAC chain + checkpoints -- DONE

**Step 5, finish:** `pytest`, rehearse demo, STRIDE, report (each writes about their own layer), update proposal.

## Rules
- Never commit `.env`, `*.db` or keys
- Don't change a function signature in `docs/interfaces.md` without telling the others
- Merge to `main` only when tests pass
