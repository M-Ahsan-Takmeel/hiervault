# HierVault

Priority-based secure vault (Bell-LaPadula + Biba) with a `SECURE_MODE` switch for before/after attack demos.

## Setup

```bash
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Generate secrets for `.env` (never commit `.env` or keys):

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"                    # SECRET_KEY
python -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"  # MASTER_KEY
python -c "import secrets; print(secrets.token_hex(32))"                        # AUDIT_SEED
```

Set `SECRET_KEY`, `MASTER_KEY` and `AUDIT_SEED` in `.env`. Secure mode is the default and fails at startup if `MASTER_KEY`/`AUDIT_SEED` are missing or `MASTER_KEY` is not valid 32-byte Base64. Then:

```bash
python demo/seed.py         # demo users + items, classroom password Demo@12345 for everyone
python run.py               # tables are created automatically if the database is new
pytest                      # 284 tests
python demo/01_idor.py      # ... up to 07_replay.py: each runs the attack before (=0) and after (=1)
```

## SECURE_MODE

| Value | Behaviour |
|---|---|
| `1` (default) | Protected. `true`, `yes`, `on` are also accepted as secure. |
| `0` | Intentionally vulnerable mode for the classroom attack demos. `false`, `no`, `off` are accepted. Never use with real data. |
| Anything else | Startup error, so a typo cannot silently downgrade security. |
| Explicitly blank | Kept only for historical test compatibility: warns loudly and runs the vulnerable demo. Set `1` for security. |

Other notes:

- Use a separate database (with its `.auditkey` and `.checkpoint` sidecars) for each mode. Never switch `SECURE_MODE` on an existing database: vulnerable mode stores plaintext and MD5 hashes, while secure mode expects AES-GCM ciphertext and Argon2 hashes. To reset a demo database, delete the DB plus sidecars and re-run `python demo/seed.py`.
- Missing `SECRET_KEY` falls back to a random per-process key instead of a fixed development key.
- Set `COOKIE_SECURE=1` (or serve over HTTPS) so the session cookie gets the `Secure` flag.
- `public_user`/any Public-clearance account cannot create items in either mode and is told to ask an administrator. Secure mode also denies direct edit/revoke requests; the UI hides create/edit/revoke buttons in both modes. In the intentionally vulnerable `SECURE_MODE=0`, direct edit/revoke requests bypass policy checks (creation stays blocked).
- Demo accounts (`public_user`, `internal_user`, `conf_user`, `secret_user`, `admin`, `officer`) all use the classroom password `Demo@12345`. The login page shows those hints only in vulnerable mode; in secure mode no credentials are displayed.

## Documentation

- [`VIVA.md`](VIVA.md) — architecture, request/data flow, responsibilities and speaking scripts for Ahsan / Amina / Kundi, exact technique-to-code map, and 15 shared viva questions.
- [`PRESENTATION.md`](PRESENTATION.md) — presentation brief for a university Information Security evaluation (CIA framing, algorithms, narrative flow, honest limitations, and a ready-to-paste prompt for a presentation-generation AI).
- [`structure.md`](structure.md) — technology inventory and complete Input → Processing → Output reference for all 19 application processes, including failure responses and `SECURE_MODE=0` differences.
- [`vulnerabilities.md`](vulnerabilities.md) — intentional `SECURE_MODE=0` weaknesses grouped by member responsibility, with how each is made, how it works, and how to use it against the app.
- [`.env.example`](.env.example) — required environment variables.
- `docs/interfaces.md` — module contracts and replay-protection header format.
- `docs/stride.md` — threat model and honest limitations.
- `docs/demo_script.md` — seven attack/defence demonstrations.
- `docs/REVIEW.md` — full-project review history and follow-up fixes.
- `PLAN.md` — tasks and revised team ownership.

The app Python code is consolidated into nine files under `app/`: `__init__.py`, `config.py`,
`db.py`, `auth.py`, `security.py`, `access.py`, `vault.py`, `crypto.py`, `audit.py` (plus
`schema.sql`, `templates/` and `static/`).

## Classroom limitations (stated honestly)

HierVault is a teaching prototype. Thread locks and rate limiting are in-process (single server process only). `MASTER_KEY` and `AUDIT_SEED` live in environment variables rather than an HSM/KMS, and the classroom audit design keeps the seed available for recovery. `SECURE_MODE=0` is intentionally insecure. These limits are expanded in `VIVA.md` and `docs/stride.md`.
