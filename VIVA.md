# HierVault — Viva & Demonstration Guide

This guide is for the three-person university Information Security evaluation. It is organised around
the final member responsibilities, so each person can open directly to their own section. Every claim
is tied to the file and function that implements it; limitations are stated honestly.

---

## 1. Shared Overview (read first, everyone)

### 1.1 What HierVault is

HierVault is a small Flask + SQLite document vault built for a classroom setting. It demonstrates a
layered access-control model and a set of defensive mechanisms, with one switch:

| Setting | Meaning |
|---|---|
| `SECURE_MODE=1` | All protections active. Default, and the only mode suitable for real data. |
| `SECURE_MODE=0` | Intentionally vulnerable classroom mode used for the before/after attack demos. Never expose it. |

Security concepts demonstrated:

- **Bell-LaPadula** confidentiality (no read-up, no write-down) with **department compartments** and
  explicit grants (need-to-know), plus **Biba** integrity (no write-up on edits).
- **AES-256-GCM envelope encryption**: a random 256-bit data key per item is wrapped by
  `MASTER_KEY`; `item_id:classification` is bound as GCM associated data so swapped ciphertext or a
  directly edited classification fails authentication.
- **Argon2id** password hashing with per-account random salts; server-side sessions stored as SHA-256
  of a random session id; account lockout; per-IP login rate limiting.
- **CSRF** protection on authenticated browser writes and **HMAC-SHA256 replay protection** on signed
  API requests (`METHOD`, `PATH?QUERY`, timestamp, nonce, body hash).
- **Tamper-evident, key-evolving audit log**: HMAC chain + one-way key ratchet + out-of-DB checkpoints.
- Shared validation, parameterized SQL in secure mode, security headers, `no-store` caching and
  generic error pages.
- A dark-first responsive UI with a persisted light/dark toggle, role-gated sidebar, accessible
  status/alert regions, a keyboard-aware mobile drawer, and offline-compatible CSS/JS (no CDNs).

### 1.2 Final repository map (9 app Python files)

```text
app/
  __init__.py     app factory: config, blueprints, template context, security headers, error handlers
  config.py       shared constants: clearance/classification, integrity, roles, item types, labels
  db.py           SQLite connection + helpers, atomic consume_view, search variants, grants
  auth.py         passwords, sessions, login/logout, lockout, rate limit, decorators, CSRF guard
  security.py     mode helpers, validation, event bridge, CSRF helpers, HMAC replay protection
  access.py       access policy + admin console routes
  vault.py        dashboard, search, item routes, downloads, signed API mirrors
  crypto.py       AES-256-GCM envelope encryption + transactional item sealing service
  audit.py        key-evolving HMAC audit chain, checkpoints, /audit routes
  schema.sql      departments, users, sessions, items, grants, audit_log, nonces
  templates/      Jinja2 pages (login, dashboard, item pages, admin, search, audit, error)
  static/         style.css (dark-first responsive theme) and app.js (theme + mobile drawer)
demo/
  seed.py         demo departments, 6 users, 5 items (classroom password Demo@12345)
  _common.py      real Flask app + fresh temp DB + optional real HTTP server for demos
  01_idor.py … 07_replay.py   seven before/after attack scripts
tests/            283 passing tests: policy, crypto, audit, auth/replay, injection/CSRF,
                  hardening, integration, UI
run.py            starts the app (debug only when FLASK_DEBUG=1 AND SECURE_MODE=0)
```

### 1.3 Revised ownership

| Member | Primary responsibility | Files they own / speak to |
|---|---|---|
| **Ahsan** | Backend request flow, access control and **encryption** | `app/__init__.py`, `app/config.py` (shared, primary owner), `app/access.py`, `app/vault.py`, `app/crypto.py` |
| **Amina** | Authentication, security controls, **testing and demos** | `app/auth.py`, `app/security.py`, `demo/01..07` (+ `_common.py`), `tests/`, `docs/stride.md`, `docs/demo_script.md` |
| **Kundi** | Database, audit chain and **UI** | `app/db.py`, `app/audit.py`, `app/schema.sql`, `app/templates/*`, `app/static/*`, `demo/seed.py` |

Original contributions: **AES-256-GCM envelope encryption with AAD binding and transactional sealing**
(Ahsan), **replay protection** (Amina), and the **key-evolving HMAC audit chain** (Kundi).

### 1.4 Architecture and canonical request flow

Layers:

1. **Presentation** — Jinja2 templates and static JS/CSS. Hiding buttons is convenience only; no
   security decision depends on the UI.
2. **Backend / routes** — Flask blueprints `auth`, `access`, `vault`, `audit`. Thin routes validate
   input, ask the policy layer, then call crypto/database/audit.
3. **Security layer** — `app/auth.py` and `app/security.py`: decorators, session identity, CSRF,
   replay, rate limiting and shared input validation.
4. **Data + cryptography layer** — `app/db.py` owns SQLite; `app/crypto.py` owns ciphertext columns;
   `app/audit.py` owns tamper-evident audit writes.

Canonical flow for a protected request:

```text
authenticate (@login_required → current_user from DB)
  → authorize  (check_access / check_create / check_revoke / admin policy / @role_required)
  → decrypt    (crypto.load_item_plaintext verifies the GCM tag)
  → consume    (db.consume_view atomic UPDATE for view/download)  OR  transactional write
  → audit      (security.log_security_event → audit.log_event)
  → respond    (HTML page, JSON, or file download; all with security headers)
```

`@require_signed` runs after `@login_required` on the `/api/...` routes and rejects stale, unsigned,
badly signed or replayed requests before the route body runs. Every DB write uses parameterized SQL in
secure mode; only clearly marked `SECURE_MODE=0` branches build SQL strings for the attack demos.

### 1.5 Database tables (`app/schema.sql`)

- `departments(id, name)` — compartments for need-to-know.
- `users(id, username, password_hash, department_id, clearance, integrity, role, failed_attempts,
  locked_until, created_at)` — clearance 0..3, integrity 0..2, role `user|admin|officer`.
- `sessions(id, user_id, request_key, csrf_token, created_at, expires_at)` — `id` is SHA-256 of the
  random cookie value; `request_key` signs API calls; `csrf_token` protects forms.
- `items(id, title, type, department_id, classification, integrity, owner_id, ciphertext, nonce,
  wrapped_key, wrap_nonce, expires_at, view_cap, views, revoked)` — ciphertext columns written only
  by `app/crypto.py`.
- `grants(user_id, item_id, granted_by)` — explicit need-to-know exception.
- `audit_log(id, ts, user_id, action, item_id, result, detail, prev_hash, tag)` — written only by
  `app/audit.py`.
- `nonces(nonce, session_id, ts)` — replay-protection nonce memory with `nonce` as primary key.

---

## 2. Ahsan — Backend Flow, Access Control & Encryption

### 2.1 Owned files and key functions

| File | Key functions / responsibilities |
|---|---|
| `app/__init__.py` | `create_app()`: reads `SECURE_MODE`, validates secure-mode secrets at startup, registers blueprints, template context (`user`, `secure_mode`, `can_create`, label maps), `ts` filter, `validate_row_ids` (rejects oversized row ids), `add_security_headers`, generic HTML/JSON error handlers, `/` → login. |
| `app/config.py` | Shared `CLEARANCE` (0..3), `INTEGRITY` (0..2), `ROLES`, `ITEM_TYPES`, display-name maps. |
| `app/access.py` | Policy decisions: `Decision`, `check_access`, `check_create`, `check_revoke`, `check_declassify_target`, `can_create_items`, admin checks (`check_admin_create_user`, `check_admin_change_clearance`, `check_admin_change_department`), `check_admin_target`. Routes: `admin_home`, `admin_create_user`, `admin_change_clearance`, `admin_change_department`, `admin_create_department`, `declassify`. |
| `app/vault.py` | `dashboard`, `search` / `run_search_by_mode`, `create_item`, `view_item`, `serve_authorized_item` (shared delivery path), `download_item`, `edit_item`, `revoke_item`, `api_item`, `api_download`, plus response helpers (`deny_access`, `error_response`, `create_error_response`). |
| `app/crypto.py` | `master_key_bytes`, `decode_master_key`, `item_aad`, `encrypt_item`, `decrypt_item`, `DecryptionError`, `ItemChanged`, `save_item`, `load_item_plaintext`, `update_item_content`, `declassify_item`, private `_seal_item_row`, `_lock_item_row`. |

### 2.2 Security techniques and why they matter

- **Single policy decision point** — `app/access.py:check_access` is a pure function returning
  `Decision(allowed, reason)`. It neither logs nor consumes views, so every route can call it freely
  and a denial reason can be recorded in the audit log while HTML users only see a generic 403.
- **Bell-LaPadula + compartments** — in `check_access`: `clearance < classification` denies
  ("no read-up"); same department or a `grants` row is required ("need-to-know"); revoked/expired and
  view-cap checks apply before delivery. When an edit is evaluated (secure mode or
  `ignore_mode=True`), Public accounts are denied, as are write-down
  (`item.classification < user.clearance`) and write-up (`user.integrity < item.integrity`, Biba).
  An `admin` role is never a clearance bypass.
- **Creation and revocation policy** — `can_create_items` and `check_create` block Public accounts
  from creating items in both modes and require a new item to use the creator's department, own
  clearance level, and integrity level no higher than the creator's. `check_revoke` allows the owner
  or an officer who can read the item and denies Public accounts when policy is evaluated;
  `edit_item`/`revoke_item` skip these policy checks in `SECURE_MODE=0` (intentional vulnerable mode).
- **Admin hierarchy limits** — `check_admin_create_user`/`check_admin_change_clearance`/
  `check_admin_change_department` reject self-change, reject managing accounts above the admin's
  clearance, cap grants at the admin's own clearance/integrity, validate roles, and allow only
  `user`/`admin` accounts from the console (`officer` is seeded out of band). The admin routes
  duplicate the range checks and audit both success and denial.
- **Envelope encryption with AAD** — `app/crypto.py:encrypt_item` generates a fresh 256-bit data key
  and a 96-bit nonce for AES-256-GCM content encryption, then wraps the data key with `MASTER_KEY`
  using a second fresh nonce. `item_aad(item_id, classification)` is supplied as GCM associated data
  to both operations, binding ciphertext to its row and label. A tag mismatch, wrong key, or
  malformed/NULL column raises `DecryptionError` — fail closed, no partial plaintext.
- **Transactional sealing** — `save_item` inserts the row and seals it inside one SQLite transaction
  so encryption failure leaves no empty item. `_lock_item_row` uses `BEGIN IMMEDIATE` and checks the
  authorized snapshot (`classification`, `department_id`, `integrity`, `revoked`) before writing;
  a concurrent change raises `ItemChanged` → HTTP 409. `declassify_item` decrypts under the old
  classification (refusing tampered data) and re-seals under the new one in the same transaction.
- **Fail-safe delivery** — `serve_authorized_item` verifies/decrypts content **before**
  `db.consume_view` so a corrupt record never costs a view; the view claim is one atomic conditional
  UPDATE. HTML, download and both signed API routes share this function so permissions and view
  budgets cannot diverge.
- **Shell hardening** — `create_app` fails at startup for missing/invalid `MASTER_KEY`/`AUDIT_SEED`
  in secure mode; `validate_row_ids` aborts impossible SQLite ids; `add_security_headers` sets CSP
  (`frame-ancestors`, `base-uri`, `form-action`, `object-src 'none'`), `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy` and forces `Cache-Control: no-store` (including downloads);
  generic error pages prevent internal leakage.

### 2.3 End-to-end flows (Ahsan presents)

**Authorized item view/download/API (`/items/<id>`, `/download`, `/api/items/<id>`,
`/api/items/<id>/download`)**

1. `@login_required` establishes `current_user`; API routes also pass `@require_signed`.
2. `serve_authorized_item` loads metadata via `db.get_item`; missing → 404.
3. `check_access(user, item, action)` returns allow or a denial in `Decision.reason`.
   Denied → `deny_access` logs `VIEW_DENIED`/`DOWNLOAD_DENIED` (or `VIEW`/`DOWNLOAD` + `DENIED`) and
   returns generic HTML 403 or JSON `{error: reason}` 403 for the API/demos.
4. `crypto.load_item_plaintext` decrypts and verifies the GCM tag; failure logs `FAIL` and returns 500.
5. In secure mode `db.consume_view(item_id)` atomically claims one view; failure is a denied access.
6. Success is logged (`VIEW`/`DOWNLOAD`, `OK`), then rendered as HTML, JSON (`wants_json()`), a file
   attachment (`send_file`), or the JSON API mirror.

**Create (`/items/new`)**

1. `@login_required` + `@csrf_protect`. Public accounts are denied in both modes (helpful 403 on GET,
   audited `CREATE`/`DENIED` on POST).
2. `body_fields` reads form/JSON; title/type/content must be text; type ∈ `ITEM_TYPES`; numeric fields
   parsed with `parse_int_field`/`whole_number` (classification, integrity, optional `view_cap` 1..1000,
   optional `expires_hours` 1..8760).
3. `meta` is built with the user's department/owner. In secure mode `check_create` validates the
   policy. `crypto.save_item` inserts and seals atomically.
4. `log_security_event(..., "CREATE", ...)` then JSON `{id}` or redirect to the item page.

**Edit (`/items/<id>/edit`)**

1. `check_access(..., "edit")` (secure mode rules; vulnerable mode allows for the Biba demo).
2. GET renders the form without showing current content (prevents reading around the view cap).
3. POST requires a text `content`; `crypto.update_item_content(item_id, content, expected=item)`
   takes the writer lock and checks the snapshot. `ItemChanged` → 409. Success logs `EDIT` and
   redirects or returns JSON.

**Declassify (`POST /items/<id>/declassify`)**

1. `@role_required("officer")`; field `classification` (or legacy `level`) is required, 0..3.
2. `check_access(..., "declassify")` requires officer and a readable item; secure mode also requires
   the new level to be strictly lower (`check_declassify_target` rule folded into the route check).
3. `crypto.declassify_item(item_id, new_classification, expected=item)` locks, decrypts under the old
   label, re-seals under the new label; `ItemChanged` → 409, `DecryptionError` → 500 (audited).
4. `DECLASSIFY` is logged as `DENIED`/`FAIL`/`OK`.

**Revoke (`POST /items/<id>/revoke`)** — secure mode applies `check_revoke` (owner or officer, able to
read, not Public); `db.revoke_item` sets `revoked=1`; logs `EDIT` with detail `revoked`.

**Admin console** — `/admin` lists safe user fields and departments; `/admin/users` validates
username/password/role/department, caps promotions, creates via `db.create_user` and hashes through
`auth.hash_password`; clearance/department changes check target existence, no self-change, no
higher-clearance target, no granting above own clearance; `/admin/departments` creates unique names.

### 2.4 Speaking script (≈3–4 minutes)

> "I own the backend request flow, the authorization policy and item encryption. Every request to a
> protected route first authenticates through `@login_required`, which reloads the user's clearances
> from SQLite on every request so permission changes take effect immediately. Then a single pure
> policy function in `app/access.py` decides access. `check_access` applies Bell-LaPadula no read-up,
> department need-to-know or an explicit grant, revocation, expiry and view caps, and for edits it
> adds Biba no write-up plus the Public-account edit denial. It returns a `Decision` with a
> human-readable reason; that reason goes into the audit log, while the browser only gets a generic
> denial.
>
> `app/vault.py` routes call that policy, then `app/crypto.py`. For delivery, HTML view, download and
> both API mirrors all go through `serve_authorized_item`, so they enforce identical permissions and
> share the atomic view budget. I decrypt and verify the GCM tag before consuming a view, so a
> tampered record cannot spend the user's budget.
>
> Encryption is AES-256-GCM envelope encryption: every item gets a random 256-bit data key and a fresh
> nonce, and the data key is wrapped by `MASTER_KEY` with another fresh nonce. Both operations use
> `item_id:classification` as associated data, so swapping ciphertext between rows or editing the
> classification column directly makes verification fail instead of silently releasing wrong data.
> `save_item`, `update_item_content` and `declassify_item` do their work in one transaction with a
> writer lock and snapshot check, so encryption and metadata never drift apart.
>
> Finally, `create_app` fails fast if secure-mode keys are missing or invalid, adds security headers,
> forces `no-store` caching and returns generic error pages."

### 2.5 Ahsan-specific likely questions

1. **Why is `check_access` pure?** It is called from multiple routes and the dashboard; keeping it
   free of logging and view consumption avoids duplicate audit rows and side effects and makes policy
   unit-testable without a DB or Flask context.
2. **Why does `ignore_mode=True` exist?** The dashboard uses it to keep its list filtered by the real
   rules even in `SECURE_MODE=0` — demonstrating "UI-only protection". A direct URL still bypasses in
   vulnerable mode, which is exactly the IDOR demo.
3. **Why is classification inside the AAD?** Without it, someone with DB write access could lower a
   record's classification column and bypass read-up checks. With AAD binding, the tag fails and
   decryption refuses. Declassification is therefore a re-seal operation, not a column update.
4. **Why does editing take `expected=item` and return 409?** The permission check and the write are
   separate steps. The `BEGIN IMMEDIATE` writer lock plus snapshot comparison catches changes made
   between authorization and writing (for example a concurrent declassification or revocation).
5. **Why decrypt before consuming a view?** A corrupt or tampered item must not burn a view. The
   atomic `UPDATE ... WHERE views < view_cap` afterwards ensures two concurrent requests cannot both
   claim the last view.
6. **How are permissions capped for admins?** Admin is a role, not a clearance override: admins
   cannot read above their clearance, cannot change their own clearance/department, and cannot grant
   or manage anything above their own clearance/integrity.

---

## 3. Amina — Authentication, Security Controls, Testing & Demos

### 3.1 Owned files and key functions

| File | Key functions / responsibilities |
|---|---|
| `app/auth.py` | `hash_password`, `verify_password`, `needs_rehash`, `dummy_verify`; `create_session`, `load_session`, `destroy_session`, `purge_expired`, `set_session_cookie`, `clear_session_cookie`; `current_user`, `current_session`, `login_required`, `role_required`; `SlidingWindowLimiter`, `rate_limiter`, `rate_limit`; `safe_next_url`, `issue_session_response`, `record_failed_login`, `login_secure`, `login_vulnerable`, `login`, `logout`; `csrf_guard` hook; `template_helpers` (`csrf_token`). |
| `app/security.py` | `configured_mode`, `secure_mode`; `body_fields`, `whole_number`, `now`, `client_ip`, `wants_json`; `log_security_event`; `csrf_token`, `check_csrf`, `reject_csrf`, `csrf_protect`; `sign_request`, `path_with_query`, `reject_replay`, `require_signed`. |
| `demo/_common.py`, `demo/01..07` | Real app + fresh temp DB, optional real HTTP server, audit-row printing; seven before/after attack scripts. |
| `tests/` | 283 tests (policy, crypto, audit, auth/replay, injection/CSRF, hardening, integration, UI). |
| `docs/stride.md`, `docs/demo_script.md` | Threat model and demo runbook. |

### 3.2 Security techniques and why they matter

- **Argon2id password hashing** — `hash_password` uses `argon2.PasswordHasher` in secure mode
  (library defaults: time_cost 3, memory 64 MiB, parallelism 4; test-overridable through
  `ARGON2_TIME_COST`/`ARGON2_MEMORY_COST`/`ARGON2_PARALLELISM`). Each hash carries a fresh random
  salt and cost parameters. `verify_password` uses the stored salt/parameters, verifies Argon2id,
  accepts legacy 32-hex MD5 hashes for the vulnerable demo and avoids timing leaks with
  `hmac.compare_digest`. `needs_rehash` upgrades legacy/weaker hashes after a successful login.
  `dummy_verify` performs comparable Argon2 work for unknown/invalid usernames.
- **MD5 only as a deliberate vulnerability** — in `SECURE_MODE=0`, `hash_password` uses unsalted MD5
  and `login_vulnerable` pastes the username/password hash into a SQL string, enabling both the
  plaintext-hash demo and SQL-injection login bypass (`demo/03_sqli.py`). Never used in secure mode.
- **Opaque server-side sessions** — `create_session` generates independent random values:
  `secrets.token_urlsafe(32)` session id, 32-byte hex `request_key`, and random `csrf_token`. SQLite
  stores only `SHA-256(session_id)`, so stealing the DB does not yield usable session tokens.
  `load_session` rejects missing/corrupt/expired expiry (fail closed) and deletes expired rows.
  Every login creates a new session id (session-fixation defence). `current_user` re-reads the user
  row each request and exposes only `id, username, department_id, clearance, integrity, role` — never
  `password_hash`.
- **Cookie flags** — session cookie is `hv_session`, `HttpOnly`, `SameSite=Lax` and `Secure` when the
  request is HTTPS or `COOKIE_SECURE=1` (all secure mode; vulnerable mode intentionally relaxed).
- **Lockout under concurrency** — five failed logins for an account set `locked_until = now + 300`.
  `record_failed_login` serializes the increment inside `BEGIN IMMEDIATE` and resets the counter on
  lock; the lock is checked before password verification (423 response). On success, the counter
  reset and password rehash use a conditional `UPDATE ... WHERE password_hash=? AND locked_until<=?`,
  so a concurrent lock or password change is never silently cleared (`LOGIN_FAIL` logged if rowcount
  is zero).
- **Per-IP rate limiting** — `@rate_limit(10, 60, scope="login")` uses `SlidingWindowLimiter`: a
  thread-safe, monotonic-time deque per `scope:client_ip` (client IP comes only from
  `remote_addr`; `X-Forwarded-For` is ignored). Blocked hits do not extend a block, memory is bounded
  (10 000 keys), and `RATE_LIMITED` audit entries are throttled to once per window.
- **CSRF protection** — each session has a random CSRF token; `check_csrf` compares
  `csrf_token`/`X-CSRF-Token` with `hmac.compare_digest`. Both an explicit `@csrf_protect` decorator
  on state-changing routes and a global `before_app_request` guard (`csrf_guard`) apply it to every
  authenticated unsafe method in secure mode (except `/api/...` and login). Login has no session yet,
  so it rejects cross-site browser submissions (`Sec-Fetch-Site: cross-site` or mismatched `Origin`,
  while allowing CLI clients without browser headers).
- **Replay protection (original contribution)** — `@require_signed` in secure mode requires
  `X-Timestamp`, `X-Nonce` (16–64 lowercase hex), `X-Signature` where the signature is
  `HMAC-SHA256(session.request_key, METHOD \n PATH?QUERY \n timestamp \n nonce \n SHA256_hex(body))`.
  The server validates header shape/ASCII before comparison, checks the 64-char signature with
  `hmac.compare_digest` **before** storing the nonce, enforces a ±30 s timestamp window, and inserts
  the nonce into `nonces` whose primary key makes reuse atomic (`IntegrityError` → replay). Old
  nonces are purged, and every rejection is logged `REPLAY_REJECTED` with the reason.
- **Shared input validation** — `body_fields` accepts form data or JSON objects, rejects non-dict JSON
  and lone Unicode surrogates (400); `whole_number` rejects booleans/floats/out-of-range; `wants_json`
  centralizes JSON error responses; `log_security_event` strips control characters before forwarding
  to the audit chain (callers must omit secrets/passwords/content).
- **Testing and attack demos** — `demo/_common.py` seeds a fresh temp SQLite DB and runs the real app
  (03/04/07 also start a real loopback HTTP server via `werkzeug.serving.make_server`). Each script
  runs the attack in `SECURE_MODE=0` then `SECURE_MODE=1` and prints the matching audit rows.
  `tests/` covers every rule and hardening fix; the full suite is **283 passed, 1 warning** (the
  intentional explicit-blank `SECURE_MODE` compatibility warning).

### 3.3 End-to-end flows (Amina presents)

**Secure login (`POST /login`)**

1. `@rate_limit(10 per 60s, scope="login")`; `login` reads `next` through `safe_next_url` (only a
   single leading `/`, no `//`, backslash or control characters).
2. Secure mode rejects cross-site browser headers (`Sec-Fetch-Site`/`Origin`).
3. `body_fields` validates JSON/form; username and password must be strings.
4. `login_secure`: username regex `[A-Za-z0-9_.@-]{1,64}` and password length 1..128; invalid input
   still runs `dummy_verify` and logs `LOGIN_FAIL`.
5. Locked account (`locked_until > now`) is denied 423 **before** password verification (logs
   `LOGIN_FAIL` with "account locked").
6. Unknown user → `dummy_verify`, generic 401; known user → `verify_password`; failure calls
   `record_failed_login` (transactional increment; 5th failure locks 300 s and logs `ACCOUNT_LOCKED`).
7. Success: `needs_rehash` may produce an Argon2id replacement; conditional UPDATE resets counters
   only if the verified hash is still current and the account is unlocked; `issue_session_response`
   purges expired sessions, creates a fresh session, logs `LOGIN_OK`, sets the cookie, and returns
   JSON (`csrf_token`, `request_key`, safe user subset) or redirects to `/dashboard`.

**Vulnerable login (`SECURE_MODE=0`)** — `login_vulnerable` builds
`SELECT * FROM users WHERE username = '<input>' AND password_hash = '<md5>'`; SQL errors are echoed
(500) and there is no lockout, rate limit or origin check. This powers the SQLi and brute-force demos.

**Logout (`POST /logout`)** — destroys the session row, logs `LOGOUT` for the current user, clears
the cookie and returns JSON or redirects to login.

**Cookie/token flow** — the raw session id exists only in the cookie; every request hashes it to
look up `sessions`, loads the fresh user row, and exposes `csrf_token()` to templates. The CSRF guard
runs before routes for unsafe HTML methods once a user is authenticated; `@csrf_protect` adds the same
check at the decorated route (defence in depth).

**Signed API request (`GET /api/items/<id>` or `/download`)**

1. `@login_required` validates the session cookie.
2. `@require_signed` (secure mode only) requires headers, validates timestamp/nonce/signature against
   `request_key` over `METHOD`, `PATH?QUERY`, timestamp, nonce, body SHA-256; verifies timestamp within
   ±30 s; atomically inserts the nonce; purges nonces older than two windows.
3. The route calls `serve_authorized_item(..., api=True)` and returns JSON. In vulnerable mode,
   `@require_signed` is a no-op so a captured request can be replayed forever (`demo/07_replay.py`).

### 3.4 Speaking script (≈3–4 minutes)

> "I own authentication, sessions, request-integrity controls and the test/demo suite. Login is
> protected by two layers: a per-IP sliding-window rate limit and a per-account lockout after five
> failures. Failures are counted inside a SQLite write transaction, and the success reset is a
> conditional update, so a burst of parallel guesses cannot slip past the counter or clear a lock
> that just landed.
>
> Passwords use Argon2id with a fresh random salt per account in secure mode. `verify_password` also
> recognises legacy MD5 hashes so the vulnerable demo keeps working, upgrades them after a valid
> login, and `dummy_verify` does equivalent work for unknown users so response time is less revealing.
>
> Sessions are opaque server-side records: the cookie holds a random id, SQLite stores only its
> SHA-256, and every request re-reads the user from the database. Cookies are HttpOnly and
> SameSite=Lax, and get Secure over HTTPS or `COOKIE_SECURE=1`. CSRF tokens are bound to the session
> and checked on authenticated unsafe HTML methods; login, which has no session yet, uses an
> origin/Sec-Fetch-Site check instead.
>
> My original contribution is replay protection for the API. `@require_signed` checks an HMAC-SHA256
> signature over method, path with query, timestamp, nonce and SHA-256 of the body, using a
> per-session request key. The timestamp must be within 30 seconds and the nonce is inserted into a
> primary-key table so a second use fails atomically. The signature is checked before the nonce is
> stored, so unauthenticated callers cannot fill the nonce table. Every rejection is audited as
> `REPLAY_REJECTED`.
>
> I also built the seven attack demos and the test suite: every demo runs the attack in vulnerable
> mode, then on the real app in secure mode, prints the audit rows proving detection, and all 283
> tests pass."

### 3.5 Amina-specific likely questions

1. **Why a server-side session table rather than Flask's signed cookie?** It allows instant logout,
   rotation on login, expiry checks, and separate per-session CSRF and API signing keys; only a
   hash of the cookie id is stored, so a database leak does not yield valid session cookies.
2. **Why does the lockout check happen before password verification?** A locked account cannot be
   guessed at all during the lock. It does reveal that the account exists, which is an accepted
   usability/security trade-off documented in `docs/stride.md`.
3. **Why sign `PATH?QUERY` not just `PATH`?** Otherwise an attacker could replay a valid signature
   against the same path with a different query string. Clients must sign the exact URL.
4. **Why check the signature before storing the nonce?** Otherwise unauthenticated requests could
   insert arbitrary nonces and exhaust or pollute the nonce table. Failed signature/timestamp checks
   also never consume a nonce.
5. **What stops session fixation?** Every successful login creates a fresh random session id and
   replaces the cookie; an attacker-provided id is never accepted as a pre-existing authenticated
   session.
6. **Why is the login CSRF check not a token?** There is no authenticated session yet to store/bind
   a token. Secure mode checks the browser's `Origin`/`Sec-Fetch-Site` and uses `SameSite=Lax` on the
   resulting session cookie.
7. **What is intentionally weak in `SECURE_MODE=0`?** MD5 passwords, string-built SQL in login and
   search, no rate limit/lockout, no CSRF checks, no session cookie hardening — all clearly marked.

---

## 4. Kundi — Database, Audit Chain & UI

### 4.1 Owned files and key functions

| File | Key functions / responsibilities |
|---|---|
| `app/schema.sql` | All seven tables; ciphertext and audit columns annotated with their sole writer modules; `CREATE TABLE IF NOT EXISTS` so it is safe to re-run. |
| `app/db.py` | `get_db` (per-request/per-thread SQLite connection, `sqlite3.Row`, foreign keys ON), `close_db`, `init_app`, `init_db`; `execute`/`query_one`/`query_all`; user helpers (`get_user`, `get_user_by_username`, `get_user_public`, `list_users`, `create_user`, `set_user_clearance`, `set_user_department`); department helpers; item metadata helpers (`get_item`, `get_item_row`, `list_items`), `search_items_safe` / `search_items_vulnerable`; `consume_view`, `revoke_item`, `set_item_classification`, `grant_access`, `has_grant`. |
| `app/audit.py` | Key handling: `_seed_key`, `_ratchet`, `_load_state`, `_store_state`, `_current_key`; `log_event`, `verify_chain`, `_verify_snapshot`, `_entry_bytes`, `_last_entry`; checkpoints `write_checkpoint`, `read_checkpoint`; routes `recent_audit_entries`, `index`, `verify`, `checkpoint`. |
| `app/templates/*.html`, `app/static/style.css`, `app/static/app.js` | All pages and front-end behaviour. |
| `demo/seed.py` | Demo departments, 6 users (all clearance/integrity/role variants) and 5 sample items; hashes each account separately so shared password has distinct salts. |

### 4.2 Security techniques and why they matter

- **One connection per request** — `get_db` stores the connection on Flask `g` (closed at app-context
  teardown by `close_db`); outside an app context (standalone demos/tests) a thread-local fallback is
  used. `sqlite3.Row` gives dict-like named columns; `PRAGMA foreign_keys = ON`.
- **Least-exposure row shapes** — `db.get_item` returns metadata only (never ciphertext columns);
  `db.get_item_row` (full row) is reserved for `app/crypto.py`; `get_user_public`/`list_users` omit
  `password_hash` and lockout fields. `execute` commits on success and rolls back on exceptions via
  `with conn:`, releasing the write lock before audit logging a rejection.
- **Atomic view cap** — `consume_view` executes one conditional UPDATE:
  `views = views + 1 WHERE id=? AND revoked=0 AND (expires_at IS NULL OR expires_at >= ?) AND
  (view_cap IS NULL OR views < view_cap)` and reports success from `rowcount == 1`. Concurrent
  requests cannot both claim the last view; policy checks alone are only a snapshot.
- **Query safety** — every secure path uses `?` parameters (`search_items_safe` uses `LIKE ?`);
  `search_items_vulnerable` is the single intentionally string-built search used only when
  `SECURE_MODE=0` (second SQL-injection demo). `set_item_classification` exists but is documented as
  column-only and never used for encrypted records (declassification must re-seal via crypto).
- **Key-evolving HMAC audit chain (original contribution)** — each entry row stores `prev_hash =
  Tag_{i-1}` and `Tag_i = HMAC-SHA256(K_i, entry_i || Tag_{i-1})`, where
  `K_0 = SHA-256(AUDIT_SEED)` and `K_{i+1} = SHA-256(K_i || "ratchet")`. The server keeps **only the
  current key** in `<db>.auditkey` (mode 0600, written via temp file + `fsync` + `os.replace` so the
  old key is gone immediately after each entry). Because ratcheting is one-way, someone who steals
  the state file later can seal new entries but cannot forge entries sealed in the past. A single
  `audit_lock` (RLock) serializes writers and verifiers; `_current_key` catches up after a crash
  (state index behind row count) and rebuilds from the seed if the state file is lost.
- **Tamper and truncation detection** — `verify_chain` holds the writer lock and replays the whole
  chain from the seed, checking `prev_hash` linkage and recomputing every HMAC tag with constant-time
  comparison (malformed tags fail closed). Two truncation checks run even for an empty table: the
  state file's key counter compared with remaining rows, and the newest checkpoint
  (`<db>.checkpoint`, written every 5 entries outside the database) compared with the row count and
  tag at that entry id. Edit, deletion, reordering and tail deletion are detected.
- **Per-database state** — state and checkpoint paths derive from the database path (or
  `AUDIT_STATE_PATH` / `AUDIT_CHECKPOINT_PATH`), so separate databases/demos never share keys or
  checkpoints. Rows are sanitized (`_clean`: printable characters only, length limits) before sealing.
- **Vulnerable mode (A09 demo)** — when `SECURE_MODE=0`, `log_event` writes plain rows with empty
  `prev_hash`/`tag`; `verify_chain` truthfully returns ok with nothing detectable, because no chain
  exists. `demo/05_audit_tamper.py` edits a row after the fact and shows the difference.
- **UI and accessibility** — `base.html` sets a dark default theme, applies a saved theme early
  from `localStorage` (`hv-theme`) to avoid flash, shows a vulnerable-mode banner, a role-gated
  sidebar (`can_create`, admin/officer sections) and accessible flash regions (`role="status"` or
  `role="alert"` for errors). Forms include CSRF tokens; destructive Revoke actions ask for
  confirmation. `app.js` toggles the theme, persists it, and manages the mobile drawer: `inert` on
  the closed sidebar/hidden content, `aria-expanded` on the menu button, Escape and backdrop close,
  and focus movement when opening/closing. All assets are local (no external CDN).

### 4.3 End-to-end flows (Kundi presents)

**Atomic view consumption** — `crypto.load_item_plaintext` succeeds → `serve_authorized_item` calls
`db.consume_view(item_id)` in secure mode → one conditional UPDATE increments `views` only if not
revoked, not expired and below `view_cap` → returns True/False → route denies or increments the
in-memory copy for display and logs `VIEW`/`DOWNLOAD`.

**Tamper-evident audit write (`audit.log_event`, secure mode)**

1. Sanitize `action` (≤50), `detail` (≤500), `result` (≤20), get `ts`.
2. Under `audit_lock`: count rows, read last row's `tag` (or `GENESIS`).
3. `_current_key(count)`: load state file or rebuild `K_0..K_count` from the seed; catch up if a
   crash left the state behind the row count.
4. Compute `Tag = HMAC-SHA256(K_i, "ts|user_id|action|item_id|result|detail" || prev_tag)`.
5. Insert row with `prev_hash=prev_tag`, `tag=Tag`; atomically store state `{index: i+1, key:
   ratchet(K_i)}` (overwriting `K_i`).
6. Every 5th entry appends `entry_id,tag` to the checkpoint file and fsyncs.

**Audit verification and checkpoint download**

- `/audit/` (`admin` or `officer` only via `@role_required`) shows the newest 200 entries with user
  names.
- `/audit/verify` calls `verify_chain()` under the lock and renders/returns `{ok, first_broken_id,
  checked}`; `/audit/checkpoint` downloads the newest checkpoint as `text/plain` attachment
  (`404` with a helpful page/JSON if none exists yet; secure mode creates one every five entries).
- `verify_chain(seed=...)` supports an auditor-supplied copy of the seed so verification can happen
  without the server holding the seed.

**UI smoke path** — start `python run.py`; log in as `admin`/`secret_user`/`public_user`; check
dashboard stat tiles and filtered lists, item create/view/edit/download, declassify as officer, admin
forms, search page, audit verify page, theme toggle persistence after reload, and the mobile drawer
using keyboard (`Tab`/`Enter`/`Escape`) and backdrop click.

### 4.4 Speaking script (≈3–4 minutes)

> "I own the database layer, the audit log and the web UI. SQLite access is centralized in
> `app/db.py`: one connection per request, named columns, parameterized SQL on every secure path.
> Metadata helpers never expose ciphertext columns; only `get_item_row` does, and only the crypto
> module calls it. The view cap is enforced atomically in one conditional UPDATE inside
> `consume_view`, so two simultaneous downloads cannot both claim the last view.
>
> My original contribution is the tamper-evident audit chain. Each row's tag is HMAC-SHA256 over its
> fields and the previous tag, using a key `K_i`. After every entry we ratchet the key forward with
> SHA-256 and atomically overwrite the key-state file, so only the current key exists on the server
> and old keys cannot be recovered from it. Verification replays the chain from `AUDIT_SEED`, checks
> every tag and link, compares the key counter with the rows left, and compares the newest
> out-of-database checkpoint — every five entries — so edits, deletions, reordering and tail
> truncation are all detected, including wiping the entire table. The honest limit is that in the
> classroom demo the seed stays in `.env`; for real forward security the auditor holds the seed and
> the server removes it after starting the chain.
>
> Finally I built the UI used in the demo: a dark-first responsive layout with a persisted light
> theme, role-gated sidebar, accessible feedback regions, a mobile drawer with `inert` and Escape/
> backdrop handling, confirmation on destructive actions, and local-only assets. Hiding controls is
> UX only — every rule is enforced server-side by Ahsan's policy."

### 4.5 Kundi-specific likely questions

1. **Why store only the current key?** A one-way ratchet means old keys cannot be derived from the
   new one. An attacker who compromises the server later can seal new entries (which the verifier
   detects if they are appended after an external checkpoint) but cannot forge entries already
   sealed.
2. **How does verification detect tail deletion (truncation)?** Two independent ways: the state
   file's key index is larger than the remaining row count, and the checkpoint file written every
   five entries points to an entry id/tag beyond or differing from the current table.
3. **What happens if the state file is lost?** `_current_key` rebuilds the key by ratcheting from
   `AUDIT_SEED` for the existing row count, so the chain continues; the seed is the root of
   verification. This is a documented classroom recovery choice.
4. **Why does `verify_chain` hold the writer lock?** Otherwise a legitimate append happening while
   verification reads could look like a truncated chain. Writers and verification serialize on the
   same process lock.
5. **Why is audit logging separate from route logging?** Every decision (allowed or denied) is
   written through `security.log_security_event` → `audit.log_event`, so the log is a complete record
   of access attempts; denial details stay there and never appear in HTML errors.
6. **How is the UI made safe and accessible?** Jinja2 auto-escapes output; CSRF tokens are present in
   every form; status/alert regions use ARIA roles; the drawer marks hidden navigation `inert` and
   supports keyboard/Escape; theme choice persists in `localStorage`; all assets are local, and
   security headers include a restrictive CSP.

---

## 5. Fifteen Shared Viva Questions (with lead member)

1. **Why both Bell-LaPadula and Biba?** *(Ahsan)* Bell-LaPadula protects confidentiality with no
   read-up and no write-down; Biba protects integrity with no write-up. HierVault keeps clearance and
   integrity as separate scales plus department compartments and grants. See `app/access.py`.
2. **What stops a Public-clearance account from creating, editing or revoking items?** *(Ahsan)*
   Creation is blocked in both modes by `can_create_items`/`check_create`. In secure mode,
   `check_access(..., "edit")` and `check_revoke` also deny Public accounts, and the shared UI hides
   create/edit/revoke actions in both modes. In `SECURE_MODE=0`, direct edit/revoke requests
   intentionally bypass those policy checks (creation stays blocked).
3. **How is an item encrypted, and why use a wrapped per-item key?** *(Ahsan)*
   `app/crypto.py:encrypt_item` generates a random AES-256 data key, encrypts content with
   AES-256-GCM under a fresh 12-byte nonce, then wraps the data key with `MASTER_KEY` using another
   fresh 12-byte nonce. Per-item keys limit reuse and allow re-wrapping/rotation; `item_aad` binds
   `item_id:classification` to both operations.
4. **What happens if someone swaps ciphertext rows or edits the classification column?** *(Ahsan)*
   The AAD no longer matches, GCM tag verification fails, `decrypt_item` raises `DecryptionError`,
   and `serve_authorized_item` returns 500 without releasing plaintext or consuming a view.
5. **Why decrypt before consuming a view?** *(Ahsan)* So a corrupt record does not cost a view; the
   atomic `db.consume_view` update then prevents concurrent over-spend of the cap.
6. **Why does declassification need special handling?** *(Ahsan)* Classification is authenticated in
   AAD. `crypto.declassify_item` locks the row, decrypts under the old label (refusing already-tampered
   data), and re-encrypts under the new label in one transaction. Only an officer can do it, strictly
   downward.
7. **How are passwords stored and verified?** *(Amina)* Argon2id with per-account random salt in
   secure mode; `verify_password` also accepts legacy MD5 for the demo and uses constant-time
   comparison; `needs_rehash` upgrades hashes after login; `dummy_verify` equalizes work for unknown
   users. MD5 is intentional only in `SECURE_MODE=0`.
8. **How do you stop brute force?** *(Amina)* Per-IP sliding window (10 login POSTs/60 s) plus a
   5-minute account lock after 5 failures; failure counting is transactional and success reset is
   conditional so concurrent requests cannot bypass or clear the lock. Limiter is in-memory,
   single-process only (documented limitation).
9. **What is session fixation and how is it prevented?** *(Amina)* `create_session` issues a new
   random session id at every login; only SHA-256 is stored; expiry is enforced fail-closed; cookies
   are `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS/`COOKIE_SECURE=1`.
10. **How does CSRF protection work?** *(Amina)* Each session has a random token; every authenticated
    unsafe HTML request must present it (form field `csrf_token` or `X-CSRF-Token`) and it is compared
    with `hmac.compare_digest`. A global guard plus explicit `@csrf_protect` enforce it. Login has no
    session yet, so secure mode rejects cross-site browser requests via `Origin`/`Sec-Fetch-Site`.
11. **Explain the replay-protection contribution.** *(Amina)* `app/security.py:sign_request` and
    `@require_signed`: HMAC-SHA256 over method, path+query, timestamp, nonce and SHA-256(body) with the
    session's random `request_key`; rejects malformed headers, bad signatures, timestamps outside
    ±30 s, and replayed nonces (primary-key insert is atomic). Signature is verified before the nonce
    is stored; rejections are logged `REPLAY_REJECTED`; no-op in vulnerable mode.
12. **How does the audit chain detect tampering and truncation?** *(Kundi)* Each tag is HMAC-SHA256 of
    the entry plus previous tag under a key ratcheted after every entry, with only the current key
    stored atomically. `verify_chain` replays under the writer lock, checking linkage/tags, the state
    counter, and per-database checkpoints every 5 entries; edits, deletions, reordering and tail
    deletion (including wiping the table) are detected.
13. **Where could SQL injection still exist, and why is that acceptable?** *(Amina + Kundi)* Only in
    intentionally marked vulnerable paths — `auth.login_vulnerable` and
    `db.search_items_vulnerable` — used only when `SECURE_MODE=0` for the classroom demo. Every
    secure path uses parameterized `?` queries; config rejects unknown `SECURE_MODE` values and
    defaults to secure.
14. **How are view caps, expiry, revocation and grants enforced — and can the dashboard leak data?**
    *(Ahsan + Kundi)* `check_access` enforces them; `consume_view` atomically claims views; `revoke`
    sets `revoked=1`; grants allow cross-department need-to-know. The dashboard calls `check_access(...,
    ignore_mode=True)` so the list stays filtered in both modes, and recent activity only resolves
    titles/links the user can currently view.
15. **What are the main limitations of this system?** *(All)* Single-process in-memory rate limiter
    and thread locks (not distributed); `MASTER_KEY`/`AUDIT_SEED` in `.env` rather than HSM/KMS;
    classroom seed recovery means full forward security needs an offline auditor seed; audit state
    and checkpoint sit next to the DB unless paths are overridden; `SECURE_MODE=0` is intentionally
    insecure; login CSRF relies on origin checks (no pre-session token); `Secure` cookie needs HTTPS
    or `COOKIE_SECURE=1`; account lockout/enumeration trade-off (423 vs 401, 409 duplicate username);
    missing items return 404 while denied items return 403; no automated on-behalf-of creation
    workflow for Public accounts; it is a teaching prototype, not a hardened multi-tenant service.

---

## 6. Suggested Live Demo Order (≈8–10 minutes)

1. **Setup (once, optional):** `.env` has `SECURE_MODE=1`, `SECRET_KEY`, `MASTER_KEY`, `AUDIT_SEED`;
   run `python demo/seed.py` to create a demo database. Note: the seven scripts each build their own
   fresh temp database, so they work without touching the seeded DB.
2. **Secure UI walk-through (`SECURE_MODE=1`):** start `python run.py`, log in as `internal_user`
   (password `Demo@12345`), show the dashboard, role-gated sidebar, theme toggle (reload to show
   persistence), and mobile-width drawer.
3. **Access-control demo in the UI:** show an allowed item, then a denied item URL (generic 403 HTML;
   audit log records the reason via `/audit/verify` as admin/officer). As `public_user`, show create is
   unavailable and `/items/new` explains to ask an administrator. Show an officer declassify flow.
4. **Run the seven attack/defence scripts** (each prints `SECURE_MODE=0` then `SECURE_MODE=1` output
   plus matching audit rows):
   - `python demo/01_idor.py` — URL item-id change blocked/logged vs allowed.
   - `python demo/02_plaintext_db.py` — plaintext read straight from DB vs ciphertext; also covers
     the encryption original contribution.
   - `python demo/03_sqli.py` — SQLi login bypass vs parameterized/validated failure.
   - `python demo/04_bruteforce.py` — unlimited guesses vs lockout/rate limit logged.
   - `python demo/05_audit_tamper.py` — edited audit row undetected vs `verify_chain` failure.
   - `python demo/06_biba_write_up.py` — low-integrity write-up allowed vs blocked/logged.
   - `python demo/07_replay.py` — captured signed request replayed vs rejected/audited.
5. **Close with `/audit/verify` and `/audit/checkpoint`** as admin/officer, plus the 283-test result
   (`pytest -q`) and the honest-limitations table.

---

## 7. Honest Limitations (say these directly)

- **Prototype scope:** a teaching app, not a hardened multi-tenant production service.
- **Secret storage:** `MASTER_KEY` and `AUDIT_SEED` live in environment variables / `.env`; a full
  server compromise exposes them. Production needs an HSM or KMS.
- **Audit forward security:** the ratchet only protects past entries if the attacker does not have
  `AUDIT_SEED`. In the classroom demo the seed remains in `.env` for recovery/verification; real
  forward security requires giving the seed to an offline auditor and removing it from the server
  after starting the chain. State (`<db>.auditkey`) and checkpoints (`<db>.checkpoint`) sit next to
  the DB by default unless `AUDIT_STATE_PATH`/`AUDIT_CHECKPOINT_PATH` point elsewhere (e.g. append-only
  external storage).
- **Single-process constraints:** rate limiting and locks are in-process (one server worker only);
  production would use shared storage (e.g. Redis) and distributed locking.
- **Intentional weakness mode:** `SECURE_MODE=0` disables access checks, encryption, SQL
  parameterization, lockout, rate limiting and CSRF, and uses MD5/plaintext; explicit blank
  `SECURE_MODE` is kept only for historical test compatibility with a loud warning. Never expose it.
- **Login CSRF / cookie flags:** `/login` has no pre-session CSRF token and relies on
  Origin/`Sec-Fetch-Site` checks; the `Secure` cookie flag requires HTTPS or `COOKIE_SECURE=1`; lockout
  responses reveal that a username exists (accepted usability trade-off).
- **Enumeration:** missing items return 404 while forbidden items return 403; duplicate usernames
  return 409 — convenient for the demo but an enumeration signal.
- **Public accounts:** creation is blocked in both modes and the UI hides create/edit/revoke
  actions; secure mode also denies direct edit/revoke, while `SECURE_MODE=0` intentionally bypasses
  those policy checks. Public users are told to ask an administrator, and there is no automated
  on-behalf-of creation workflow yet.
- **UI:** responsive and accessible within reason (ARIA roles, keyboard drawer, focus outlines), but
  not formally audited against WCAG; screenshots for `docs/demo_script.md` must still be captured by
  hand.

---

## 8. Read-In-This-Order Guide

**Everyone first:** `README.md` → this file §1 → `PRESENTATION.md` → `structure.md` →
`docs/interfaces.md` → `docs/stride.md` → `docs/demo_script.md` → `PLAN.md`.

**Ahsan (backend, access control, encryption):**
1. `app/__init__.py` — startup validation, headers, error handling.
2. `app/config.py` — shared labels/scales.
3. `app/access.py` — `Decision`, `check_access`, create/revoke/declassify/admin rules and routes.
4. `app/crypto.py` — `encrypt_item`/`decrypt_item`, `item_aad`, `save_item`, `_lock_item_row`,
   `update_item_content`, `declassify_item`.
5. `app/vault.py` — `dashboard`, `run_search_by_mode`, `create_item`, `serve_authorized_item`,
   `edit_item`, `revoke_item`, API mirrors.
6. Tests: `tests/test_policy.py`, `tests/test_policy_ahsan.py`, `tests/test_crypto.py`.

**Amina (authentication, security controls, tests/demos):**
1. `app/security.py` — mode parsing, validation, event bridge, CSRF, `sign_request`/`require_signed`.
2. `app/auth.py` — passwords, sessions, decorators, limiter, lockout, login/logout, `csrf_guard`.
3. `demo/_common.py` then `demo/01_idor.py` … `demo/07_replay.py`, and `demo/seed.py` for accounts.
4. Tests: `tests/test_auth_replay.py`, `tests/test_injection_csrf.py`,
   `tests/test_hardening.py`, `tests/test_integration.py`.

**Kundi (database, audit chain, UI):**
1. `app/schema.sql` — tables and column ownership comments.
2. `app/db.py` — connection handling, user/item helpers, `consume_view`, `search_items_*`.
3. `app/audit.py` — `log_event`, `_ratchet`, `_current_key`, `_store_state`, `verify_chain`,
   checkpoints, `/audit` routes.
4. `app/templates/base.html`, `app/static/style.css`, `app/static/app.js`, then the page templates.
5. `demo/seed.py`; tests `tests/test_crypto.py`, `tests/test_audit.py`, `tests/test_merged_ui.py`.

**Quick commands**

```bash
# full suite (283 passed, 1 expected blank-SECURE_MODE warning)
.venv/bin/python -m pytest -q

# any attack demo, both modes, on a fresh temp DB
.venv/bin/python demo/01_idor.py
.venv/bin/python demo/07_replay.py

# run the app (after filling .env and optionally `python demo/seed.py`)
.venv/bin/python run.py
```
