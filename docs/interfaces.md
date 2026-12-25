# Interface contract (FROZEN on Day 1)
Anyone who needs to change something here must message the other two first.

## Shared constants (`app/config.py`, shared; primary owner Ahsan)
- CLEARANCE: PUBLIC=0, INTERNAL=1, CONFIDENTIAL=2, SECRET=3
- INTEGRITY: LOW=0, MEDIUM=1, HIGH=2
- ROLES: 'user', 'admin', 'officer'
- `current_app.config["SECURE_MODE"]` is True/False. Read it, never redefine it.

## Shared data shapes (plain Python dicts)
- **user**: `{id, username, department_id, clearance, integrity, role}`  (never contains password_hash)
- **item** (metadata only): `{id, title, type, department_id, classification, integrity, owner_id, expires_at, view_cap, views, revoked}`  (never contains ciphertext)

## Kundi provides (`app/db.py`, `app/audit.py`)
| Function | Returns | Notes |
|---|---|---|
| `db.get_db()` | sqlite connection | row_factory = dict-like |
| `db.query_one(sql, params=())` / `db.query_all(sql, params=())` / `db.execute(sql, params=())` | row / list / lastrowid | runs any SQL string (Amina's login uses a string-built query in vulnerable mode) |
| `db.get_user(user_id)` / `db.get_user_by_username(name)` | user dict + `password_hash, failed_attempts, locked_until` or None | |
| `db.create_user(username, password_hash, department_id, clearance, integrity, role)` | user_id | |
| `db.get_item(item_id)` | item dict or None | metadata only |
| `db.list_items()` | list of item dicts | Ahsan filters with `check_access` |
| `db.consume_view(item_id)` | True if a view was available and was used, False if cap reached | ONE atomic UPDATE ... WHERE views < view_cap; handles items with no cap |
| `audit.log_event(user_id, action, item_id, result, detail="")` | None | result is `'OK'`, `'DENIED'` or `'FAIL'`; item_id may be None |
| `audit.verify_chain()` | `{ok: bool, first_broken_id: int or None, checked: int}` | |

## Ahsan provides (`app/access.py`, `app/crypto.py`, `app/vault.py`)
| Function | Returns | Notes |
|---|---|---|
| `crypto.save_item(meta: dict, plaintext: bytes)` | item_id | inserts row, encrypts, stores ciphertext in one transaction |
| `crypto.load_item_plaintext(item_id)` | bytes | raises `crypto.DecryptionError` if tampered |
| `crypto.update_item_content(item_id, plaintext, expected=None)` | None | `expected` snapshot prevents stale edits (`ItemChanged`) |
| `crypto.declassify_item(item_id, new_classification, expected=None)` | None | re-seals content for the new classification AAD |
| `access.check_access(user, item, action)` | `Decision(allowed: bool, reason: str)` | action is `'view'`, `'edit'`, `'download'` or `'declassify'`. Pure check, does NOT log and does NOT consume a view |
| Routes: `/dashboard`, `/items/...`, `/admin/...`, `/audit/verify` | | Route flow: login_required -> check_access -> (view: consume_view) -> crypto service -> audit.log_event |
| Item search route | | parameterized SQL when SECURE_MODE, string-built when not (second SQLi demo) |
| Admin user creation | | calls Amina's `hash_password` and Kundi's `db.create_user` |

## Amina provides (`app/auth.py`, `app/security.py`)
| Function | Returns | Notes |
|---|---|---|
| `auth.current_user()` | user dict or None | reads session cookie, checks session in DB and expiry |
| `@login_required` | decorator | redirects to /login (or 401 for /api) |
| `@role_required('admin')` | decorator | 403 otherwise |
| `auth.hash_password(pw)` / `verify_password(pw, hash)` | str / bool | Argon2id when SECURE_MODE |
| `security.require_signed` | decorator | for `/api/...` routes, see headers below. No-op when not SECURE_MODE |
| `security.csrf_protect` | decorator / hook | on all HTML POST forms. `{{ csrf_token() }}` available in templates |

### Replay-protection request format (for /api routes)
Headers: `X-Timestamp` (unix seconds), `X-Nonce` (random 16+ hex chars), `X-Signature` =
`HMAC_SHA256(session.request_key, METHOD + "\n" + PATH + "\n" + X-Timestamp + "\n" + X-Nonce + "\n" + SHA256_hex(body))`
Rejected if: bad signature, timestamp more than 30 s away from server time, or nonce already seen.
The signed path is `PATH?QUERY` (the query string is included when present). Each rejection is logged as `REPLAY_REJECTED`.
The API routes themselves are written by Ahsan: `GET /api/items/<id>` and `GET /api/items/<id>/download`, both decorated with `@require_signed`.

## Audit action names (use exactly these strings)
`LOGIN_OK, LOGIN_FAIL, LOGOUT, ACCOUNT_LOCKED, RATE_LIMITED, CSRF_REJECTED, REPLAY_REJECTED, CREATE, VIEW, VIEW_DENIED, EDIT, EDIT_DENIED, DOWNLOAD, DOWNLOAD_DENIED, DECLASSIFY, ADMIN_CREATE_USER, ADMIN_CHANGE_CLEARANCE, ADMIN_CHANGE_DEPT`

## Conventions
- Python 3.10+, Flask blueprints named `auth`, `access`, `vault`, `audit`
- Only edit files marked with your name in the `# OWNER:` line. Need a change elsewhere? Ask the owner.
- Never commit `.env`, `*.db`, keys.
