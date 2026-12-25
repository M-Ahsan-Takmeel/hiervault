# HierVault Project Plan (split by layer)

## Who does what
| Member | Layer | Files / folders |
|---|---|---|
| **Kundi** | **Database, audit chain & UI**: stored data, tamper-evident log, pages | `app/schema.sql`, `app/db.py`, `app/audit.py` (audit chain + audit/checkpoint routes), `app/templates/*`, `app/static/*`, `demo/seed.py` |
| **Ahsan** | **Backend, access control & encryption**: app logic, policy rules, crypto | `app/__init__.py`, `app/config.py` (shared), `app/access.py` (rule engine + admin routes), `app/vault.py` (item routes), `app/crypto.py` (AES-256-GCM encryption + sealing service) |
| **Amina** | **Authentication, security controls, testing & demos**: login, replay, attacks | `app/auth.py` (login, sessions, passwords, lockout, rate limit, decorators), `app/security.py` (CSRF, replay, validation, event bridge), `demo/01..07`, `tests/`, `docs/` (STRIDE, demo script) |

Original contributions: **Replay protection** (Amina), **AES-256-GCM envelope encryption with AAD binding and transactional sealing** (Ahsan), and **Key-evolving HMAC audit chain** (Kundi).

## The only thing you must agree on together (Day 1)
1. Table columns in `app/schema.sql`
2. The 6 shared functions in `docs/interfaces.md`
After that, each person works alone in their own files.

## Order of work
**Step 1, everyone (Day 1-2):** create repo, one branch each, agree on schema + interfaces.

**Step 2, build (in parallel)**
- [x] Kundi: create tables + `db.py` helpers; seed script; original key-evolving HMAC audit chain (`app/audit.py`) -- DONE, see docs/kundi_done.md
- [x] Ahsan: app factory, `check_access` (all rules), vault + admin routes, AES-256-GCM envelope encryption (`app/crypto.py`) -- DONE, see docs/ahsan_done.md
- [x] Amina: register/login, Argon2, sessions, lockout, rate limit, CSRF, replay protection -- DONE, see docs/amina_done.md

**Step 3, vulnerable mode:** each person adds the weak `SECURE_MODE=0` behaviour for their own part (no access checks, plaintext, string-built SQL, no lockout, editable log, no Biba).

**Step 4, attacks + originals**
- [x] Amina: attack scripts 01 to 07 + replay protection (nonce, timestamp, HMAC) -- DONE
- [x] Kundi: upgrade audit log to key-evolving HMAC chain + checkpoints -- DONE

**Step 5, finish:** `pytest`, rehearse demo, STRIDE, report (each writes about their own layer), update proposal.

## Rules
- Never commit `.env`, `*.db` or keys
- Don't change a function signature in `docs/interfaces.md` without telling the others
- Merge to `main` only when tests pass
