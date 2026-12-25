# HierVault Team Agreement
Share this file with all three members. It says who owns what, what each person delivers, and how the parts connect.
The exact function names and data shapes are in `docs/interfaces.md` and the tables are in `app/schema.sql`. Both are frozen on Day 1.

## Three rules that prevent conflicts
1. **You only edit your own files.** Each file starts with `# OWNER: name`. If you need a change in someone else's file, ask them.
2. **Connect only through `docs/interfaces.md`.** Call other people's functions exactly as written there, even before they are finished. Until then, use a simple fake version (stub) so you are not blocked.
3. **Everything has two modes.** Each part must behave weakly when `SECURE_MODE=0` and securely when `SECURE_MODE=1`. Each person adds the weak mode for their own part.

## Who owns what
| | Kundi: Database, audit log & UI | Ahsan: Backend, access control & encryption | Amina: Authentication, security controls, testing & demos |
|---|---|---|---|
| Files | `schema.sql`, `db.py`, `audit.py`, `templates/`, `static/`, `demo/seed.py` | `__init__.py`, `config.py` (shared), `access.py`, `vault.py`, `crypto.py` | `auth.py`, `security.py`, `demo/01-07`, `tests/`, `docs/stride.md`, `docs/demo_script.md` |
| OWASP | A02, A08, A09 | A01 | A07, A03 |
| Original work | Key-evolving HMAC audit chain | AES-256-GCM envelope encryption with AAD binding + transactional sealing | Replay attack and defence (HMAC + nonce) |

Full detail for each person is in `docs/brief_kundi.md`, `docs/brief_ahsan.md` and `docs/brief_amina.md`.

## Hand-offs (who waits for whom)
- Day 1: **all** agree on schema + interfaces. Nobody codes before this.
- Kundi's `db.py` + `create_user` + `get_item` -> needed first by Amina (login) and Ahsan (dashboard). Kundi does these first (Day 2-3).
- Amina's `current_user()` + `login_required` -> needed by Ahsan's routes. Amina does these first. Until then Ahsan uses a fake `current_user()` that returns a hard-coded user.
- Ahsan's `check_access` -> needed by the attack demos. Done by the middle of the project.
- Attack demos (Amina) come last because they need everything else working.

## Definition of "done" for each person
A part is done when: it follows the interface exactly, works in both modes, has tests in `tests/`, and the owner can show the attack and the defence for their items.
