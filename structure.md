# HierVault — Structure, Technology and Process Reference

This file is the complete technical reference for the final codebase: the technology inventory,
the 9-file application layout, and **every process** documented as
**Input → Processing → Output**, including failure responses and the intentional differences in
`SECURE_MODE=0`.

Verified against the repository code, `requirements.txt`, `app/schema.sql`, `run.py`, the demos and
the test suite. Commands in this document use `.venv/bin/python` (or plain `python` inside an active
virtualenv).

---

## A. Technology and component inventory

### A.1 Requirements (`requirements.txt`, unpinned)

| Library | Used for | Where |
|---|---|---|
| **Flask** | Web framework: app factory, blueprints, routing, `request`, `g`, `abort`, `redirect`, `url_for`, `flash`, `render_template`, `jsonify`, `Response`, `send_file`, `current_app` | `app/*.py`, `run.py`, `tests/` |
| **Werkzeug** (Flask dependency) | WSGI server in `run.py` and in demos needing a real socket (`werkzeug.serving.make_server`), `HTTPException` error handling, `secure_filename`-style filename safety via `send_file` header encoding | `app/__init__.py`, `demo/_common.py` |
| **Jinja2** (Flask dependency) | Server-side HTML templates with auto-escaping, inheritance, filters/context | `app/templates/*.html`, `app/__init__.py` (`ts` filter) |
| **cryptography** | AES-256-GCM authenticated encryption via `cryptography.hazmat.primitives.ciphers.aead.AESGCM` and `cryptography.exceptions.InvalidTag` | `app/crypto.py` |
| **argon2-cffi** | Argon2id password hashing via `argon2.PasswordHasher` (and `VerificationError`, `InvalidHashError`) | `app/auth.py`, `demo/seed.py` |
| **python-dotenv** | Loads `.env` into process environment (`load_dotenv()`) | `app/__init__.py` |
| **pytest** | Automated test runner | `tests/`, `pytest.ini` |
| **requests** | HTTP client used by demos 03/04/07 against a real loopback server | `demo/03_sqli.py`, `demo/04_bruteforce.py`, `demo/07_replay.py` |

### A.2 Python standard library components

| Module | Used for | Where |
|---|---|---|
| `sqlite3` | SQLite database access, `Row` results, transactions, `IntegrityError` | `app/db.py`, `app/auth.py`, `app/crypto.py`, `tests/`, `demo/_common.py` |
| `secrets` | Random `SECRET_KEY` fallback, session ids, request keys, CSRF tokens | `app/__init__.py`, `app/auth.py` |
| `hashlib` | SHA-256 session-id hashing, seed-to-key derivation, audit key ratchet, body digests; legacy MD5 demo hashes | `app/auth.py`, `app/security.py`, `app/audit.py` |
| `hmac` | `hmac.new` / `hmac.compare_digest` for audit tags, API signatures, legacy MD5 compare, CSRF token compare | `app/security.py`, `app/audit.py`, `app/auth.py` |
| `base64` | Strict Base64 decoding of `MASTER_KEY` | `app/crypto.py` |
| `os` | Environment variables, `os.urandom` nonces, atomic state file (`os.open`, `os.replace`, `os.fsync`) | `app/*.py` |
| `re` | Username, MD5, nonce regular expressions | `app/auth.py`, `app/security.py` |
| `time` | Unix timestamps (`now`, `int(time.time())`) and monotonic rate-limiter time | `app/auth.py`, `app/security.py`, `app/vault.py`, `app/audit.py` |
| `threading` | In-process `RLock`/`Lock` for audit writes, limiter and rate-limit log throttling; thread-local DB fallback | `app/audit.py`, `app/auth.py`, `app/db.py` |
| `functools` | `@functools.wraps` for decorators (`login_required`, `role_required`, `csrf_protect`, `rate_limit`, `require_signed`) | `app/auth.py`, `app/security.py` |
| `collections` | `defaultdict(deque)` for the sliding-window limiter | `app/auth.py` |
| `dataclasses` | Frozen `Decision(allowed, reason)` policy result | `app/access.py` |
| `io` | `BytesIO` for download responses | `app/vault.py` |
| `json` | Audit key-state JSON read/write | `app/audit.py` |
| `warnings` | Loud warning when `SECURE_MODE` is explicitly blank | `app/security.py` |
| `logging` (via `app.logger`) | Server-side exception logging; demo server quieting | `app/__init__.py`, `demo/_common.py` |
| `pathlib`, `tempfile` | Temp demo databases and project root paths | `demo/_common.py`, `tests/` |
| `subprocess`, `sys`, `contextlib`, `textwrap`-free stdout capture (`io.StringIO`) | Demo/test process management and output capture | `tests/`, `demo/` |

### A.3 Data stores and sidecar files

| Store | Contents | Writer |
|---|---|---|
| SQLite DB (default `hiervault.db`, or `DATABASE` env / `create_app(database=...)`) | Tables in `app/schema.sql`: `departments`, `users`, `sessions`, `items`, `grants`, `audit_log`, `nonces` | `app/db.py` (schema + helpers), `app/auth.py` (users/sessions via helpers), `app/crypto.py` (ciphertext columns), `app/audit.py` (audit rows), `app/security.py` (nonces via `db.execute`) |
| `<db>.auditkey` (or `AUDIT_STATE_PATH`) | JSON `{"index": int, "key": "<hex>"}`: the **current only** audit key, file mode `0600` | `app/audit.py:_store_state` |
| `<db>.checkpoint` (or `AUDIT_CHECKPOINT_PATH`) | Append-only lines `entry_id,tag` written every 5 sealed audit entries | `app/audit.py:write_checkpoint` |
| `.env` | Local runtime secrets/config (`SECURE_MODE`, `SECRET_KEY`, `MASTER_KEY`, `DATABASE`, `AUDIT_SEED`, optional envs) — not committed | loaded by `python-dotenv` |

Optional environment variables read by code: `COOKIE_SECURE`, `FLASK_DEBUG`, `ARGON2_TIME_COST`,
`ARGON2_MEMORY_COST`, `ARGON2_PARALLELISM`, `AUDIT_STATE_PATH`, `AUDIT_CHECKPOINT_PATH`.

### A.4 Application code layout (9 Python modules + schema/templates/static)

| Path | Responsibility |
|---|---|
| `app/__init__.py` | `create_app()`: config/secret validation, DB init, blueprint registration, template context, `ts` filter, oversized-row-id guard, security headers, error handlers, `/` redirect |
| `app/config.py` | Shared constants: `CLEARANCE`, `INTEGRITY`, `ROLES`, `ITEM_TYPES`, display label maps |
| `app/db.py` | SQLite connection lifecycle (`get_db`, `close_db`, `init_app`, `init_db`), user/department/item helpers, atomic `consume_view`, search variants, revoke/classification helpers, grants |
| `app/auth.py` | Passwords, sessions, request identity, decorators, lockout, rate limiter, login/logout routes, global CSRF guard, template `csrf_token` helper |
| `app/security.py` | `SECURE_MODE` parsing, shared validation/request helpers, audit event bridge, CSRF primitives, HMAC replay protection |
| `app/access.py` | Pure access policy (`Decision`, `check_access`, `check_create`, `check_revoke`, `check_declassify_target`, `can_create_items`, admin policy functions) + admin console routes and officer declassify route |
| `app/vault.py` | Dashboard, search, item create/view/edit/download/revoke, shared `serve_authorized_item`, signed API mirrors, response helpers |
| `app/crypto.py` | `MASTER_KEY` decoding, `item_aad`, AES-256-GCM `encrypt_item`/`decrypt_item`, transactional sealing service (`save_item`, `load_item_plaintext`, `update_item_content`, `declassify_item`) |
| `app/audit.py` | Audit-chain write/verify/ratchet/checkpoints and `/audit/`, `/audit/verify`, `/audit/checkpoint` routes |
| `app/schema.sql` | Frozen table definitions (all `IF NOT EXISTS`) |
| `app/templates/*.html` | `base`, `login`, `dashboard`, `item_new`, `item_view`, `item_edit`, `search`, `admin`, `audit_verify`, `error` |
| `app/static/style.css`, `app/static/app.js` | Dark-first responsive CSS and vanilla JS (theme persistence + mobile drawer) |
| `run.py` | Entry point: builds app, enables debug only if `FLASK_DEBUG=1` and not secure mode |

### A.5 Front-end and other tooling

- **HTML/Jinja2 templates**: shared `base.html` layout with dark `<html data-theme="dark">`, early
  inline theme bootstrap from `localStorage("hv-theme")`, vulnerable-mode banner, role-gated sidebar,
  flash regions (`role="status"` / `role="alert"`), CSRF hidden inputs.
- **CSS (`style.css`)**: no framework/CDN; custom properties for dark and light themes; responsive
  layout and horizontal `.table-wrap` scrolling.
- **Vanilla JavaScript (`app.js`, no dependencies)**: theme toggle with icon/label/ARIA updates and
  persistence; mobile sidebar drawer (< 900px) toggling `nav-open`, `aria-expanded`, `inert` on the
  closed sidebar/content, focus movement, Escape/backdrop/close button, breakpoint reset.
- **Demo helpers**: `demo/_common.py` creates a fresh temp DB per `make_app`, sets
  `SECURE_MODE/MASTER_KEY/AUDIT_SEED/DATABASE` env, builds the real app and seeds it; `start()`
  runs a real threaded Werkzeug server for HTTP-based attacks.
- **Test helpers**: `tests/conftest.py` lowers Argon2 cost and provides fresh app/DB fixtures;
  `tests/harness.py`, `tests/support_db.py`, `tests/kundi_conftest.py` are stand-ins/helpers for
  focused unit tests; `tests/test_integration.py` uses the real app with temp DBs; UI tests use
  Flask test client HTML assertions (no Selenium/Playwright dependency); browser smoke testing is
  manual or scripted via the running app.

### A.6 Security parameters at a glance

| Setting | Value |
|---|---|
| Clearance / classification | `PUBLIC=0`, `INTERNAL=1`, `CONFIDENTIAL=2`, `SECRET=3` |
| Integrity | `LOW=0`, `MEDIUM=1`, `HIGH=2` |
| Roles | `user`, `admin`, `officer`; only officer declassifies; admin-console grants `user`/`admin` only |
| Item types | `document`, `secret` |
| Master/data key size | 32 bytes (AES-256); `MASTER_KEY` Base64-decoded strictly to 32 bytes |
| GCM nonces | 96 bits (12 bytes) new random nonce for content encryption and again for key wrapping |
| GCM tag | 128-bit tag appended to ciphertext/wrapped key by `cryptography` AESGCM |
| AAD | `f"{item_id}:{classification}".encode("utf-8")` for both GCM operations |
| Password hash | Argon2id: `time_cost=3`, `memory_cost=65536 KiB` (64 MiB), `parallelism=4` defaults; random salt in encoded hash; legacy MD5 32-hex accepted for demo |
| Session | random `token_urlsafe(32)` id; SHA-256 stored; `SESSION_TTL=3600` s; cookie `hv_session` |
| Unlock/lockout | 5 failures → `locked_until = now + 300` s |
| Login rate limit | 10 POSTs per 60 s per IP (`scope="login"`) |
| Replay | ±30 s window; nonce `[0-9a-f]{16,64}`; signature 64 hex chars; nonces older than 2 windows purged |
| Request body cap | 1 MiB (`MAX_CONTENT_LENGTH`) |
| Audit checkpoint interval | Every 5 sealed entries; recent UI list limited to 200 entries |
| Row id guard | Route `item_id`/`user_id` > `2**63 - 1` → 404 |

---

## B. Process walkthroughs (Input → Processing → Output)

Each process states its inputs (forms/JSON, URL params, cookies, headers, environment), ordered
processing by file/function, tables/transactions touched, outputs, failure responses, and
`SECURE_MODE=0` differences. Status codes are the actual responses returned by handlers.

### 1. Application startup and configuration validation

- **Input:** environment / `.env` (`SECURE_MODE`, `SECRET_KEY`, `MASTER_KEY`, `AUDIT_SEED`,
  `DATABASE`, optional `COOKIE_SECURE`, `ARGON2_*`, `AUDIT_STATE_PATH`, `AUDIT_CHECKPOINT_PATH`);
  optional `database` argument to `create_app`; `app/schema.sql`; existing SQLite file.
- **Processing:**
  1. `app/__init__.py` calls `load_dotenv()`.
  2. `app/security.py:configured_mode()` parses `SECURE_MODE` (default `"1"`): secure values
     `1/true/yes/on`; vulnerable values `0/false/no/off`; explicit `""` emits `RuntimeWarning` and
     returns `False` (legacy compatibility); any other value raises `RuntimeError`.
  3. `create_app()` sets `SECRET_KEY` (env value unless blank/`dev`/`change-me`, else random
     `secrets.token_hex(32)`), `SECURE_MODE`, `DATABASE` (argument or env default `hiervault.db`),
     `MASTER_KEY`, `AUDIT_SEED`, `MAX_CONTENT_LENGTH=1024*1024`.
  4. If secure mode: missing `MASTER_KEY` or `AUDIT_SEED` raises `RuntimeError` with setup hint;
     `AUDIT_SEED` equal to blank/`change-me` raises `RuntimeError`; `crypto.decode_master_key`
     strictly Base64-decodes `MASTER_KEY` and requires exactly 32 bytes.
  5. `db.init_app(app)` registers `teardown_appcontext(close_db)`; inside `app.app_context()`,
     `db.get_db()` opens the SQLite file; if `sqlite_master` has no `users` table, `db.init_db()`
     executes `app/schema.sql` (tables use `IF NOT EXISTS`).
  6. Registers blueprints `auth`, `audit`, `vault`, `access`; installs template context processor
     (`user`, `secure_mode`, `can_create`, `CLEARANCE_NAMES`, `INTEGRITY_NAMES`), `ts` filter,
     `validate_row_ids` URL preprocessor (aborts 404 for ids > `2**63 - 1`), `add_security_headers`
     after-request hook (CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
     forced `Cache-Control: no-store`), HTTPException and Exception error handlers, `/` redirect to
     login.
  7. `run.py` chooses `debug = FLASK_DEBUG == "1" and not SECURE_MODE`, then `app.run(debug=...)`.
- **Output:** a configured Flask app; DB schema auto-created on a fresh DB; startup error if
  configuration is invalid. All responses later carry the security headers.
- **Failures:** invalid `SECURE_MODE` → `RuntimeError`; missing/invalid `MASTER_KEY` or
  `AUDIT_SEED` in secure mode → `RuntimeError`; DB open/schema errors propagate at startup/first
  access; debug never enabled in secure mode.
- **`SECURE_MODE=0` differences:** startup skips `MASTER_KEY`/`AUDIT_SEED` checks and key validation;
  missing `SECRET_KEY` still gets a random per-process key; explicit blank mode emits warning; app
  can run without secrets (but crypto/audit demo behavior is plaintext/unchained).

### 2. Login

- **Input:** `GET /login` or `POST /login`; form or JSON body (`username`, `password`, optional
  `next`); browser headers `Origin`, `Sec-Fetch-Site`; cookie not required; client IP
  (`request.remote_addr`); limiter state.
- **Processing:**
  1. Decorator `@rate_limit(10, 60, scope="login")` applies to POST only in secure mode.
  2. Route `app/auth.py:login`: `next_url = safe_next_url(request.values.get("next"))` (only
     single-leading-slash same-site paths; rejects `//`, backslash, non-printable).
  3. GET → `render_template("login.html", error=None, next=next_url)`.
  4. POST secure mode: origin guard rejects `Sec-Fetch-Site: cross-site` or `Origin` not matching
     `request.host_url` (403 login page/JSON). Then `body_fields()` validates form/JSON (malformed
     JSON/non-dict/lone surrogates → 400); `username`/`password` must be strings (400).
  5. Secure `login_secure`: username regex `[A-Za-z0-9_.@-]{1,64}` and password length 1..128; bad
     shape runs `dummy_verify` and logs `LOGIN_FAIL`. Fetch user with parameterized
     `db.get_user_by_username`; if `locked_until > now`, log `LOGIN_FAIL` (`DENIED`, `"account
     locked"`) and return 423 with remaining minutes. Unknown user → `dummy_verify`, log `LOGIN_FAIL`,
     generic 401. Verify via `verify_password` (Argon2 or legacy MD5 with constant-time compare).
     Failure → `record_failed_login` (transactional increment; 5th failure resets counter and sets
     `locked_until = now + 300`, logging `LOGIN_FAIL` and `ACCOUNT_LOCKED`), generic 401.
  6. Success: if `needs_rehash` produce a new Argon2id hash; conditional UPDATE resets
     `failed_attempts`/`locked_until`/`password_hash` only if the verified hash still matches and the
     account is unlocked; if 0 rows → log `LOGIN_FAIL` (`account changed during login`) and 401.
     Else `issue_session_response`: `purge_expired()`; `create_session` inserts row
     `sessions(id=SHA-256(random id), user_id, request_key=token_hex(32), csrf_token=token_urlsafe(24),
     created_at, expires_at=now+3600)`; logs `LOGIN_OK`; JSON response returns
     `{ok, csrf_token, request_key, user:{id,username,role}}` (200) or HTML redirects to `next_url` or
     `/dashboard` (302); sets cookie `hv_session` (`max_age=3600`, `HttpOnly`, `SameSite=Lax`,
     `Secure` if HTTPS or `COOKIE_SECURE=1`).
  7. Rate-limit failure before route: logs `RATE_LIMITED` (at most once/window) and returns 429 with
     `Retry-After` (JSON `{ok:false,error}` when `wants_json()`).
- **Output:** authenticated session cookie + `sessions` row + audit `LOGIN_OK`; JSON or redirect.
- **Failures:** 400 invalid body/field types; 401 wrong credentials/unknown user/race; 403 cross-site
  origin; 423 locked account; 429 rate limited; 500 only on unexpected server failure.
- **`SECURE_MODE=0` differences:** no rate limiting, no origin check; `login_vulnerable` builds
  `SELECT * FROM users WHERE username = '<input>' AND password_hash = '<md5(input)>'` (SQL injection);
  DB errors return 500 with SQL text; no lockout; `hash_password` returns unsalted MD5; cookie is
  set without `HttpOnly`/`SameSite`/`Secure`; still logs `LOGIN_OK`/`LOGIN_FAIL`.

### 3. Logout

- **Input:** `POST /logout`; cookie `hv_session`; CSRF token in form field `csrf_token` or header
  `X-CSRF-Token` (secure mode, authenticated); Accept/JSON.
- **Processing:** Global `auth.csrf_guard` (before request) enforces CSRF for authenticated unsafe
  HTML methods in secure mode (logs `CSRF_REJECTED`, returns 403 on failure). Route `auth.logout`:
  `current_user()`; if user: delete `sessions` row matching SHA-256 of cookie (`destroy_session`),
  log `LOGOUT`; build JSON `{ok:true}` or redirect to login; `clear_session_cookie` deletes
  `hv_session`.
- **Output:** JSON 200 or 302 redirect; expired cookie; session row removed; audit `LOGOUT`.
- **Failures:** 403 CSRF failure (secure mode, no logout); unauthenticated POST simply clears
  cookie/redirects (no logout event).
- **`SECURE_MODE=0` differences:** CSRF check skipped; session still destroyed and `LOGOUT` logged
  if cookie maps to a session; `csrf_token` not enforced.

### 4. Dashboard loading

- **Input:** `GET /dashboard`; session cookie; Accept header; DB rows.
- **Processing:** `@login_required` (unauthenticated → redirect `/login?next=...` or JSON 401).
  Route `vault.dashboard`: `db.list_items()` returns non-revoked item metadata; each item is included
  only when `check_access(user, item, "view", ignore_mode=True)` allows (real policy rules in both
  modes). For included items compute `can_edit` / `can_declassify` via `check_access(...,
  ignore_mode=True)` and `can_revoke` via `check_revoke`. Stats aggregate visible count, owned count,
  total views, and denied count from `audit_log` (`user_id`, `result='DENIED'`). Recent activity:
  last 6 audit rows for the user; template titles resolved only from the current authorized visible
  set. Department name looked up via `db.query_one`. Renders `dashboard.html`.
- **Output:** HTML 200 dashboard with filtered item list, stat tiles, recent activity, user clearance
  and department, role-gated controls/sidebar.
- **Failures:** unauthenticated redirect/401; DB/template unexpected error → generic 500 page/JSON.
- **`SECURE_MODE=0` differences:** list stays filtered because `ignore_mode=True` (this is the
  "UI-only protection" weakness); direct item URLs are not checked (`check_access` allows when
  ignore_mode is false); audit activity rows still query the same table (unchained).

### 5. Search

- **Input:** `GET /search?q=<term>` or `GET /items/search?q=<term>`; session cookie.
- **Processing:** `@login_required`; `vault.search` reads `q`; empty term → no query (`items=None`).
  `run_search_by_mode(term)`:
  - secure: `db.search_items_safe(term)` uses parameterized `LIKE ?` (`WHERE revoked=0 AND title LIKE
    ? ORDER BY id`); result rows filtered by `check_access(user, item, "view").allowed`; returns
    `(items, None, None)`.
  - vulnerable: builds SQL string `SELECT * FROM items WHERE revoked = 0 AND title LIKE '%<term>%'
    ORDER BY id`, calls `db.search_items_vulnerable(term)` (itself string-built); exceptions are
    caught and returned as `(None, sql, str(error))` for display.
  JSON requests return `{"items": [...]}` (filtered/raw according to mode); HTML renders
  `search.html` with results and, in vulnerable mode, the SQL and any SQL error.
- **Output:** HTML search page or JSON `{items: [...]}`; 200.
- **Failures:** unauthenticated redirect/401; in vulnerable mode malformed injected SQL is caught
  and shown in the page (not a 500); secure mode input is bound as a parameter so it is not executed.
- **`SECURE_MODE=0` differences:** string-built SQL enables SQL injection (second SQLi demo) and
  results are not access-filtered (leaks titles/metadata of items the user should not see).

### 6. Create item

- **Input:** `GET /items/new` or `POST /items/new`; form or JSON fields `title`, `content`, `type`,
  optional `classification`, `integrity`, `view_cap`, `expires_hours`; session cookie; CSRF token on
  POST.
- **Processing:** `@login_required`, `@csrf_protect`.
  - `can_create_items(user)` must be true (clearance > PUBLIC) in **both** modes. GET for Public →
    HTML 403 error page explaining to ask an administrator; POST → `deny_access` logs
    `CREATE`/`DENIED` and returns JSON reason 403 or generic HTML 403.
  - GET otherwise renders `item_new.html`.
  - POST: `body_fields()` (form/JSON, 400 on malformed JSON/surrogates); `content`, `title`, `type`
    must be text (400); `type` defaults `"document"` and must be in `ITEM_TYPES` (400);
    `parse_int_field`/`whole_number` parses `classification` (default user clearance, 0..3),
    `integrity` (default user integrity, 0..2), `view_cap` (optional, 1..1000), `expires_hours`
    (optional, 1..8760) with ValueError → 400 re-render/form error.
  - Builds `meta` (title truncated to 200 or `"untitled"`, type, user's department, classification,
    integrity, owner id, view_cap, expires_at = now + hours*3600 or None).
  - Secure mode: `check_create(user, meta)` (type, same department, classification equals own
    clearance, valid integrity ≤ own integrity, view_cap ≥ 1) — denial logs `CREATE`/`DENIED` 403.
  - `crypto.save_item(meta, content)` inserts row + encrypts in one transaction → item id.
  - Logs `CREATE`/`OK` (item id only; titles are never written to audit detail). JSON `{id}` 200 or
    flash + redirect 302 to item view.
- **Output:** new item row (ciphertext or plaintext depending on mode), audit `CREATE`, JSON `{id}`
  or redirect to `/items/<id>`.
- **Failures:** 403 public/CSRF/policy; 400 malformed/validation; 404 never; 500 on unexpected DB /
  crypto failure (transaction rolls back).
- **`SECURE_MODE=0` differences:** `check_create` is skipped (a user can supply a different valid
  classification/integrity level within 0..3/0..2 via API; policy enforcement off), CSRF check
  skipped, `save_item` stores plaintext in `ciphertext` with empty key columns; the public-account
  creation block still applies.

### 7. View item (HTML or JSON)

- **Input:** `GET /items/<item_id>`; session cookie; Accept/JSON.
- **Processing:** `@login_required` → `vault.view_item` → `serve_authorized_item(item_id, "view")`:
  1. `db.get_item(item_id)`; missing → `abort(404)` (generic HTML/JSON 404 error handler).
  2. `check_access(user, item, "view")`; denied → `deny_access` logs `VIEW_DENIED`/`DENIED` with
     reason and returns 403 (JSON `{error: reason}` for JSON callers, generic HTML 403 otherwise).
  3. `crypto.load_item_plaintext(item_id)` decrypts and verifies GCM tag; `DecryptionError` logs
     `VIEW`/`FAIL` and returns a 500 with the fixed message "Item integrity check failed. Contact an
     administrator." (HTML error page or JSON `{error: ...}`).
  4. If secure mode: `db.consume_view(item_id)` atomically checks revoked/expiry/view cap and
     increments `views`; False → `deny_access` logs `VIEW_DENIED` (`view cap reached or item
     unavailable`) 403; True → `item["views"] += 1`.
  5. Logs `VIEW`/`OK` (unless logged failure earlier). JSON response `{id,title,content}` 200 or
     renders `item_view.html` with item, decoded text, edit/revoke button flags, department name.
- **Output:** HTML item page or JSON 200; view count incremented (secure), audit `VIEW`.
- **Failures:** unauthenticated redirect/401; 404 missing; 403 denied/cap; 500 decryption failure;
  generic 500 on unexpected errors.
- **`SECURE_MODE=0` differences:** `check_access` returns allow (IDOR demo), plaintext is returned,
  `consume_view` is skipped entirely (views not incremented, cap/expiry/revocation not applied),
  logs `VIEW`/`OK`.

### 8. Download item

- **Input:** `GET /items/<item_id>/download`; session cookie (no `@require_signed`; it is a browser
  route).
- **Processing:** `@login_required` → `vault.download_item` → shared `serve_authorized_item(item_id,
  "download")`: same steps as process 7 through permission check, decryption, secure `consume_view`,
  audit `DOWNLOAD`/`OK`. On success (not API): content is sent as an attachment via `send_file(
  BytesIO(content), mimetype="application/octet-stream", as_attachment=True, download_name=
  f"{sanitized_title}.txt", conditional=False)`. Filename keeps alphanumerics and ` ._-`, max 80
  characters, fallback `item`. Response gets `Cache-Control: no-store` from the global after-request
  hook.
- **Output:** binary/text file download (`<title>.txt`, `application/octet-stream`), audit
  `DOWNLOAD`; no HTML/JSON page (unless error).
- **Failures:** unauthenticated redirect/401; 404 missing; 403 `DOWNLOAD_DENIED` (generic HTML 403
  or JSON reason); 500 decryption `DOWNLOAD`/`FAIL` or unexpected error.
- **`SECURE_MODE=0` differences:** access rules bypassed, plaintext downloaded, no view consumed;
  audit `DOWNLOAD`/`OK`.

### 9. Signed API item and API download

- **Input:** `GET /api/items/<item_id>` or `GET /api/items/<item_id>/download`; session cookie;
  replay headers `X-Timestamp`, `X-Nonce`, `X-Signature` (secure mode); optional query string (part
  of signed path); body (hashed in signature).
- **Processing:**
  1. `@login_required` outer: unauthenticated `/api/...` gets JSON 401 (`wants_json` true for
     `/api/` paths).
  2. `@require_signed` (`app/security.py`): in secure mode requires current session; missing any
     header → `reject_replay("missing replay-protection headers")`; timestamp must be ASCII digits
     ≤ 12 chars and nonce match `^[0-9a-f]{16,64}$` else `malformed timestamp or nonce`; compute
     `expected = sign_request(request_key, METHOD, path_with_query(), timestamp, nonce,
     request.get_data())` where `path_with_query()` is `request.path` plus `?query_string`; reject
     non-hex/length mismatch/bad HMAC with constant-time compare → `bad signature`; then check
     `abs(now - int(timestamp)) > 30` → `stale or future timestamp`; insert
     `nonces(nonce, session_id, ts)` (primary key) → `IntegrityError` means `replay detected (nonce
     already used)`; delete nonces with `ts < now - 60`; then call route.
     Every rejection logs `REPLAY_REJECTED`/`DENIED` with detail `reason: METHOD path` and returns
     JSON `{error: reason}` 401 (signature is verified **before** the nonce insert).
  3. Route calls `serve_authorized_item(item_id, "view"|"download", api=True)`: missing item → JSON
     `{error:"not found"}` 404; `check_access`; denial → JSON `{error: reason}` 403 with
     `VIEW_DENIED`/`DOWNLOAD_DENIED` log; decrypt/tag check (`500` via `error_response` with the
     fixed integrity-check message when decryption fails); secure `consume_view` (JSON 403 denial if
     cap/unavailable); logs
     `VIEW`/`DOWNLOAD` `OK` with detail `"via API"`.
  4. Success output: `/api/items/<id>` → JSON `{id, title, content}` 200; `/api/items/<id>/download`
     → JSON `{id, content}` 200 (decoded text; **not** a file attachment even for `/download`).
- **Output:** signed JSON API responses; nonce row (secure); audit entries.
- **Failures:** 401 missing/invalid/expired/replayed signature or unauthenticated; 403 policy/view
  cap; 404 missing item; 500 decryption failure; JSON bodies for all.
- **`SECURE_MODE=0` differences:** `@require_signed` is a no-op — no headers, timestamp or nonce
  needed, so a captured request can be replayed indefinitely (`demo/07_replay.py`); access policy
  allows and `consume_view` is skipped; responses remain JSON and audit logs `VIEW`/`DOWNLOAD` `OK`
  with `"via API"`.

### 10. Edit item (including stale-edit handling)

- **Input:** `GET /items/<item_id>/edit` or `POST /items/<item_id>/edit`; session cookie; CSRF token
  on POST; form or JSON `content`.
- **Processing:** `@login_required`, `@csrf_protect`; `db.get_item(item_id)` missing → 404 abort;
  `check_access(user, item, "edit")`; denied → `deny_access` logs `EDIT_DENIED`/`DENIED` and returns
  403 (JSON reason or generic HTML). GET renders `item_edit.html` with metadata only (no current
  content shown). POST: `body_fields()`; `content` must be a string else 400; calls
  `crypto.update_item_content(item_id, content.encode(), expected=item)`:
  - transaction (`with conn:`), `_lock_item_row` executes `BEGIN IMMEDIATE`, re-reads full row via
    `db.get_item_row`, compares `expected` on `classification`, `department_id`, `integrity`,
    `revoked`; any difference raises `ItemChanged`.
  - `_seal_item_row(conn, item_id, row["classification"], plaintext)` encrypts and updates
    `classification, ciphertext, nonce, wrapped_key, wrap_nonce`.
  - `ItemChanged` → 409 `"Item permissions changed. Reload before editing."`.
  Logs `EDIT`/`OK`; JSON `{ok:true}` 200 or flash + redirect to view page.
- **Output:** updated/sealed item row, audit `EDIT`; JSON or redirect.
- **Failures:** 401/redirect unauthenticated; 403 CSRF/policy; 404 missing item; 400 non-string
  content/malformed body; 409 snapshot changed; 500 unexpected/DB/encryption error (rollback).
- **`SECURE_MODE=0` differences:** `check_access` allows, so Biba write-ups (`06_biba_write_up.py`)
  and direct edits by Public-clearance accounts succeed; CSRF checks skipped, encryption stores
  plaintext again; the `BEGIN IMMEDIATE` snapshot check and 409 still run.

### 11. Revoke item

- **Input:** `POST /items/<item_id>/revoke`; session cookie; CSRF token (secure mode).
- **Processing:** `@login_required`, `@csrf_protect`; item missing → 404 abort. Secure mode calls
  `check_revoke(user, item)` (Public accounts denied; must be owner or officer; clearance ≥
  classification; same department or grant); denial logs `EDIT_DENIED`/`DENIED` with detail
  `revoke: <reason>` via `deny_access(..., "edit", ...)` and returns 403. Calls `db.revoke_item`
  (`UPDATE items SET revoked = 1 WHERE id = ?`); logs `EDIT`/`OK` with detail `"revoked"`; JSON
  `{ok:true}` or flash + redirect to dashboard.
- **Output:** item marked `revoked=1` (excluded from `list_items`, delivery denied; still present as
  an audit/DB row), audit `EDIT`; JSON or redirect 302.
- **Failures:** 401/redirect; 403 CSRF/policy; 404 missing item; 500 DB error.
- **`SECURE_MODE=0` differences:** `check_revoke` is skipped, so any authenticated user (including a
  Public-clearance account) can revoke any item; CSRF skipped; audit `EDIT`/`OK` still logged.

### 12. Admin create user

- **Input:** `POST /admin/users`; admin session cookie; CSRF token; form or JSON `username`,
  `password`, `role` (default `"user"`), `department_id`, `clearance`, `integrity`.
- **Processing:** `@role_required("admin")` (unauthenticated redirect/401; non-admin 403 JSON or
  HTML error page); `@csrf_protect`; `body_fields()`; `username`/`password`/`role` must be strings
  else 400; `parse_int_field`/`whole_number` ranges: `department_id` 0..10^9 default 0; `clearance`
  0..3 (secure) or 0..10^6 (vulnerable) default 0; `integrity` 0..2 (secure) or 0..10^6 default 0.
  - Secure validation: `USERNAME_RE` 1–64 chars; password 8–128 chars; role in `ROLES` else 400;
    role in `ADMIN_GRANTABLE_ROLES` (`user`, `admin`) else 403 (officer accounts are seed/out-of-band
    only); department must exist (`department_exists`); clearance ≤ acting admin's clearance;
    integrity ≤ acting admin's integrity; duplicate username 409. Policy denials use a local `deny`
    that logs `ADMIN_CREATE_USER`/`DENIED` with reason and returns 403, while 400/409 validation
    errors return directly. `db.create_user(username, hash_password(password), department_id,
    clearance, integrity, role)`; concurrent duplicate `sqlite3.IntegrityError` → 409.
  - Vulnerable mode: only non-empty username/password are required; skips format/role/department/
    promotion/duplicate prechecks; `hash_password` produces MD5; invalid role/values up to 10^6
    accepted; duplicate still hits DB unique constraint → 409.
  - Success logs `ADMIN_CREATE_USER`/`OK` (`created <username>`), `finish_admin_request` returns JSON
    `{"id": user_id}` 200 or flash + redirect `/admin`.
- **Output:** new `users` row, audit event, JSON id or redirect.
- **Failures:** 401/redirect; 403 role/CSRF/promotion cap/grantable role; 404 none; 400 invalid
  text/int/range/format/department; 409 duplicate; 500 unexpected DB error.
- **`SECURE_MODE=0` differences:** validation and promotion caps above skipped (except admin role,
  CSRF off, non-empty username/password); hashes are unsalted MD5; console template allows all
  `ROLES` when rendering (including `officer`), though creating an officer still works in mode 0
  because route role check is skipped; errors differ only by the relaxed checks/time format.

### 13. Admin change clearance

- **Input:** `POST /admin/users/<user_id>/clearance`; admin session; CSRF; field `clearance`.
- **Processing:** `@role_required("admin")`; `@csrf_protect`; `parse_int_field(body_fields(),
  "clearance", None, 0, MAX_CLEARANCE if secure else 10^6)`; missing/invalid → 400. Secure:
  `check_admin_target(actor, user_id, "ADMIN_CHANGE_CLEARANCE")`:
  - `db.get_user_public(user_id)` missing → 404;
  - target is self → log `ADMIN_CHANGE_CLEARANCE`/`DENIED` (`cannot change your own account`) 403;
  - target clearance > actor clearance → log `DENIED` (`user id outranks the admin`) 403;
  - new clearance > actor clearance → log `DENIED` (`above admin's own clearance`) 403.
  Calls `db.set_user_clearance(user_id, new_clearance)`; logs `ADMIN_CHANGE_CLEARANCE`/`OK`
  (`user <id> -> <level>`); `finish_admin_request("Clearance updated.", ok=True)` → JSON `{ok:true}`
  200 or redirect `/admin`.
- **Output:** updated `users.clearance`, audit row, JSON/redirect.
- **Failures:** 401/redirect; 403 role/CSRF/self/higher target/above own; 404 target unknown (secure);
  400 missing/invalid; 500 unexpected.
- **`SECURE_MODE=0` differences:** skips target existence/self/outranking/promotion-cap guards,
  accepts range 0..10^6; update silently affects zero rows for unknown user but still logs OK; CSRF
  skipped.

### 14. Admin change department

- **Input:** `POST /admin/users/<user_id>/department`; admin session; CSRF; field `department_id`.
- **Processing:** `@role_required("admin")`; `@csrf_protect`; `parse_int_field(..., "department_id",
  None, 0, 10^9)` → 400 if missing/invalid. Secure: `check_admin_target(actor, user_id,
  "ADMIN_CHANGE_DEPT")` (404 unknown target; 403 self or target above actor, logged
  `ADMIN_CHANGE_DEPT`/`DENIED`); `department_exists[department_id]` else 400 `"unknown department"`.
  `db.set_user_department`; logs `ADMIN_CHANGE_DEPT`/`OK` (`user <id> -> dept <id>`);
  `finish_admin_request("Department updated.", ok=True)` → JSON `{ok:true}` or redirect `/admin`.
- **Output:** updated `users.department_id`, audit row, JSON/redirect.
- **Failures:** 401/redirect; 403 role/CSRF/self/higher target; 404 unknown user (secure); 400
  missing/invalid/unknown department (secure); 500 unexpected.
- **`SECURE_MODE=0` differences:** skips target/self/higher checks and department existence check;
  accepts any id 0..10^9; updates zero rows silently for unknown ids while logging OK; CSRF skipped.

### 15. Admin create department

- **Input:** `POST /admin/departments`; admin session; CSRF; field `name`.
- **Processing:** `@role_required("admin")`; `@csrf_protect`; `name = body_fields().get("name")`;
  must be a string ≤ 100 chars after strip else 400; stripped empty → 400 `"name is required"`;
  `db.create_department(name)` parameterized insert into `departments(name)` (unique); duplicate
  `sqlite3.IntegrityError` → 409 `"department already exists"`;
  `finish_admin_request("Department created.", id=department_id)` → JSON `{"id": id}` 200 or flash +
  redirect `/admin`. (No dedicated audit event exists for department creation.)
- **Output:** new department row; JSON id or redirect.
- **Failures:** 401/redirect; 403 role/CSRF; 400 malformed/missing/too long/empty; 409 duplicate;
  500 unexpected.
- **`SECURE_MODE=0` differences:** CSRF check skipped; admin role is still required; validation and
  duplicate handling are identical.

### 16. Declassify item

- **Input:** `POST /items/<item_id>/declassify`; officer session; CSRF; form or JSON `classification`
  (legacy alias `level` also accepted).
- **Processing:** `@role_required("officer")` (non-officer 403); `@csrf_protect`; `db.get_item` →
  missing 404 abort; `body_fields()`; `raw_level = classification` or legacy `level`; missing → 400;
  `parse_int_field` range 0..3 → 400 if invalid. `check_access(actor, item, "declassify")` enforces
  officer role and access rules; in secure mode also requires `new_classification <
  item.classification` (the route checks `new_classification >= item.classification`; the pure
  `check_declassify_target` function encodes the same rule). Denial logs `DECLASSIFY`/`DENIED` with
  reason and returns JSON `{error: reason}` 403 or HTML error page 403 "Declassification denied."
  Calls `crypto.declassify_item(item_id, new_classification, expected=item)`:
  `BEGIN IMMEDIATE` lock + snapshot check (`ItemChanged` → 409); `decrypt_item(row)` under the old
  classification (tamper/corruption → `DecryptionError`, logged `DECLASSIFY`/`FAIL` and 500
  `"this item failed its integrity check and cannot be declassified"`); `_seal_item_row` re-encrypts
  under the new classification in the same transaction. Success logs `DECLASSIFY`/`OK` (`->
  <new_classification>`), JSON `{ok:true}` 200 or flash + redirect view page.
- **Output:** item classification lowered and ciphertext re-sealed (or plaintext re-stored in
  vulnerable mode), audit row, JSON/redirect.
- **Failures:** 401/redirect; 403 non-officer/CSRF/policy/not-strictly-lower; 404 item; 400
  missing/invalid level; 409 stale snapshot; 500 tampered item/unexpected error.
- **`SECURE_MODE=0` differences:** strict lowering is not enforced (an officer may set any level
  0..3, including same/higher), access check allows, CSRF skipped, sealing stores plaintext; the
  snapshot check/409 still applies.

### 17. Audit log view, verification and checkpoint download

- **Input:** `GET /audit/`, `GET /audit/verify`, `GET /audit/checkpoint`; session cookie in role
  `admin` or `officer`; Accept/JSON.
- **Processing:** `@role_required("admin","officer")` (others 403, unauthenticated redirect/401).
  - `/audit/` → `recent_audit_entries()` (SQL join `audit_log` with `users` for username, ORDER BY
    id DESC LIMIT 200) and renders `audit_verify.html` with `result=None`.
  - `/audit/verify` → `audit.verify_chain()` (takes `audit_lock`, checks whole chain and sidecars);
    if `wants_json()` returns JSON `{ok, first_broken_id, checked}` 200; else renders
    `audit_verify.html` with the result and recent entries.
  - `/audit/checkpoint` → `read_checkpoint()` (env `AUDIT_CHECKPOINT_PATH` or `<db>.checkpoint`);
    no checkpoint → JSON/HTML 404 (non-JSON shows helpful "No checkpoint yet. Secure mode creates one
    every five entries." page; JSON uses abort(404)); otherwise returns `text/plain` response
    `f"{entry_id},{tag}\n"` with `Content-Disposition: attachment; filename="audit-checkpoint.txt"`.
- **Output:** audit HTML page, JSON verification result, or checkpoint text attachment.
- **Failures:** 401/redirect unauthenticated; 403 wrong role; 404 no checkpoint; unexpected file/read
  or seed errors → generic 500 (or RuntimeError if AUDIT_SEED missing while secure, normally blocked
  at startup).
- **`SECURE_MODE=0` differences:** `verify_chain` truthfully returns `{ok: true, first_broken_id:
  null, checked: <rows>}` without validating (no chain material exists); `/audit/` still lists last
  200 rows; no checkpoints are written by `log_event`, so `/audit/checkpoint` normally 404s on a
  fresh DB (an existing sidecar file, if present, would still be served).

### 18. Encryption/sealing and decryption flows

- **Input:** plaintext bytes from create/edit (strings encoded as UTF-8), item metadata (`title`,
  `type`, `department_id`, `classification`, `integrity`, `owner_id`, optional `expires_at`,
  `view_cap`), existing item row, `MASTER_KEY` from app config/environment; OS randomness.
- **Processing (secure mode):**
  - `save_item(meta, plaintext)`: SQLite transaction (`with conn:`) inserts `items` metadata,
    obtains `lastrowid`; `_seal_item_row` calls `encrypt_item(plaintext, item_id,
    classification)`: generate 32-byte random data key (`AESGCM.generate_key(256)`), random 12-byte
    `nonce`, `aad = f"{item_id}:{classification}".encode()`, `ciphertext =
    AESGCM(data_key).encrypt(nonce, plaintext, aad)` (tag appended), random 12-byte `wrap_nonce`,
    `wrapped_key = AESGCM(master_key_bytes()).encrypt(wrap_nonce, data_key, aad)`; then UPDATE
    `items` sets `classification, ciphertext, nonce, wrapped_key, wrap_nonce`. Commit; any exception
    rolls back the row. Returns item id.
  - `decode_master_key(raw)` strictly Base64-decodes (`validate=True`) and requires 32 bytes; errors
    are `RuntimeError`. `master_key_bytes()` reads `current_app.config["MASTER_KEY"]` or env.
  - `load_item_plaintext(item_id)`: `db.get_item_row(item_id)` (full row incl. ciphertext columns)
    or `LookupError`; `decrypt_item(row)`: rebuild `aad` from row `id`/`classification`; unwrap
    `data_key = AESGCM(master_key).decrypt(wrap_nonce, wrapped_key, aad)`; decrypt content
    `AESGCM(data_key).decrypt(nonce, ciphertext, aad)` → plaintext bytes. Any `InvalidTag`,
    `ValueError`, `TypeError`, `KeyError` (wrong key, tamper, bad AAD, NULL/malformed columns) is
    converted to `DecryptionError` with no plaintext released.
  - `update_item_content(item_id, plaintext, expected=None)`: transaction; `_lock_item_row` executes
    `BEGIN IMMEDIATE`, reads current row, compares `expected` snapshot on `classification`,
    `department_id`, `integrity`, `revoked` (mismatch → `ItemChanged`); seals under the current row
    classification.
  - `declassify_item(item_id, new_classification, expected=None)`: transaction; lock + snapshot;
    `decrypt_item(row)` under old label (tampered record raises `DecryptionError`); `_seal_item_row`
    under new label. Old ciphertext/key wrapped under old AAD is replaced.
- **Output:** sealed row columns (`ciphertext` with tag, `nonce` 12 bytes, `wrapped_key` with tag,
  `wrap_nonce` 12 bytes, `classification`), or plaintext bytes for authorized delivery; failed
  decryption raises `DecryptionError`.
- **Failures:** `DecryptionError` → delivery routes log `FAIL` and return a 500 with the fixed
  integrity-check message (declassification returns its own fixed 500); `ItemChanged` → route
  returns 409; missing item in `load_item_plaintext` → `LookupError` (routes check `db.get_item`
  first); missing/invalid `MASTER_KEY` → `RuntimeError` (prevented at startup in secure mode);
  transaction errors roll back.
- **`SECURE_MODE=0` differences:** `encrypt_item` returns `{ciphertext: plaintext, nonce: b"",
  wrapped_key: b"", wrap_nonce: b""}` and `_seal_item_row` writes plaintext directly;
  `decrypt_item` returns `ciphertext` bytes unchanged; key validation is skipped at startup; no AAD
  or tag. `demo/02_plaintext_db.py` reads content straight from the DB file.

### 19. Audit-chain write, ratchet, verification and checkpoint flow

- **Input:** event fields (`user_id`, `action`, `item_id`, `result`, `detail`) from routes and
  `security.log_security_event` (`action` ≤ 50, `detail` ≤ 500, `result` ≤ 20 after `_clean`
  printable sanitization); `AUDIT_SEED` config/env or optional auditor-supplied `seed` to
  `verify_chain(seed=...)`; state file `<db>.auditkey`/`AUDIT_STATE_PATH`; checkpoint file
  `<db>.checkpoint`/`AUDIT_CHECKPOINT_PATH`; existing `audit_log` rows.
- **Processing:**
  - Write (`app/audit.py:log_event`): sanitize fields, `ts = int(time.time())`.
    - Vulnerable mode: INSERT `audit_log` with `prev_hash=""`, `tag=""`; no lock/ratchet/checkpoint.
    - Secure mode under `audit_lock` (`threading.RLock`): count rows; last row's `tag` (or
      `GENESIS`); `_current_key(count)`: load state JSON (`{"index","key"}`) from file; if missing/
      unreadable rebuild `K_0 = SHA-256(AUDIT_SEED)` and ratchet `count` times returning
      `(count, key)`; if present, ratchet `key` `count - index` times when state is behind (crash
      between insert and state write), or return state index/key as-is when ahead (truncation
      kept detectable); `entry_bytes = "ts|user_id|action|item_id|result|detail"` UTF-8;
      `tag = HMAC-SHA256(K_i, entry_bytes || prev_tag_utf8).hexdigest()`; INSERT audit row with
      `prev_hash=prev_tag`, `tag=tag`; `_store_state(index+1, _ratchet(key))` writes JSON to
      `<path>.tmp` mode `0600` with `flush`+`fsync` then `os.replace` (old key overwritten); every
      5th sealed entry (`(count+1) % 5 == 0`) `write_checkpoint(count+1, tag)` appends
      `"entry_id,tag\n"` with `flush`+`fsync` to the checkpoint file.
  - Verify (`verify_chain(seed=None)`): under the same lock, load all audit rows ordered by id; in
    vulnerable mode return ok without checks. Secure: `key = SHA-256(seed or AUDIT_SEED)`; replay
    from `prev_tag = "GENESIS"`, recompute each expected tag over row fields/`prev_tag`, compare
    stored `tag` (as bytes, `hmac.compare_digest`) and `row["prev_hash"] == prev_tag`; mismatch →
    `{ok: False, first_broken_id: row_id, checked: len(rows)}`; advance `prev_tag = row["tag"]` and
    `key = _ratchet(key)`. Truncation check 1: loaded state exists and `state["index"] > len(rows)` →
    broken at `len(rows)+1`. Truncation check 2: newest checkpoint exists and (`entry_id > len(rows)`
    → broken `len(rows)+1`; else `rows[entry_id-1]["tag"] != checkpoint["tag"]` → broken
    `entry_id`). Success → `{ok: True, first_broken_id: None, checked: len(rows)}`.
  - `read_checkpoint()` ignores blank/malformed lines and returns the last valid
    `{entry_id, tag}` with `entry_id >= 1` (None if none); `write_checkpoint`/`read_checkpoint`
    accept an explicit path override too.
- **Output:** sealed `audit_log` row (`prev_hash`, `tag`), updated state file with only the current
  key, periodic checkpoint line, verification result dict or checkpoint text download.
- **Failures:** edited/deleted/reordered row → verification `ok=False` with first broken id;
  deleted tail before checkpoint → state index check fails; deleted tail after checkpoint/whole
  table wiped → checkpoint check fails; malformed state structure (negative index/wrong key size)
  → `RuntimeError("Invalid audit state...")` (other unreadable state → rebuild from seed); missing
  seed in secure mode → `RuntimeError`; malformed checkpoint line is skipped, never crashes
  verification.
- **`SECURE_MODE=0` differences:** rows are written plain (no `prev_hash`/`tag`); `verify_chain`
  returns `{ok: True, first_broken_id: None, checked: N}` and cannot detect edits/deletions
  (`demo/05_audit_tamper.py`); no checkpoints are written and no ratchet state is maintained;
  `_seed_key` is not needed for verification in this mode.

---

## C. Failure-response quick reference

| Code | Typical causes |
|---|---|
| **400** | Malformed JSON, JSON/array/value type mismatch, lone Unicode surrogate, missing/invalid integer or enum field, missing content/classification/division name, invalid password/username format (admin create) |
| **401** | Wrong/unknown credentials (generic), unauthenticated API request JSON, missing/malformed/bad signature, stale/future timestamp, replayed nonce |
| **403** | Access policy denial (HTML generic / JSON reason), role check failure, CSRF failure (secure mode), public account create (both modes) or secure-mode public edit/revoke, admin caps/self-change/grantable role, cross-site login POST, declassify denied, non-admin HTTP requests |
| **404** | Missing item/user target (view/edit? edit uses `abort(404)` generic; API JSON not found), page not found, no checkpoint yet, oversized row id (> 2^63-1) |
| **405** | Wrong HTTP method on a route (Flask `HTTPException` handled generically) |
| **409** | Duplicate username/department, stale edit/declassify snapshot (`ItemChanged`) |
| **423** | Account locked (remaining minutes in message; lock checked before password verification) |
| **429** | Per-IP login rate limit exceeded; includes `Retry-After` header |
| **500** | Decryption/GCM tag failure (`DecryptionError`) with fixed integrity-check message, tampered item declassification failure, unstructured server/DB error (generic message; details logged server-side), vulnerable-mode SQL errors intentionally echoed in login |

All HTML errors use `error.html`; API/JSON requests use `{"error": "..."}` (except successful
payloads such as `{"id": ...}` / `{"ok": true}`, which are JSON 200). `wants_json()` is true for
`/api/...`, JSON request bodies, or `Accept: application/json` without `text/html`. All responses get
`Cache-Control: no-store` and the security headers from `add_security_headers`.
