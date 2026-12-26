# HierVault — Intentional Vulnerabilities

HierVault is a university security project. It has two modes:

| Mode | Purpose |
|---|---|
| `SECURE_MODE=1` (default) | Protected build. The access rules, encryption, audit chain, lockout, CSRF checks, and replay protection are active. |
| `SECURE_MODE=0` | Deliberately vulnerable classroom build used by the attack/defence demos. Red warning banners are shown on every page. **Never use it with real data.** |

This document explains the weaknesses that exist **only in `SECURE_MODE=0`**: who owns each layer, where the weakness is introduced in code, how it works, and how it is used against the running app.

> **Database rule:** storage and password formats differ between modes. Always use a separate database (plus its `.auditkey` and `.checkpoint` sidecars) for each mode. Do not switch `SECURE_MODE` on an existing database file.

## Running the vulnerable app safely

```bash
cd /home/dell-chromebook/projects/hiervault

# Fresh vulnerable database
SECURE_MODE=0 DATABASE=/tmp/opencode/hiervault_vuln.db .venv/bin/python demo/seed.py

# Start the vulnerable app
SECURE_MODE=0 DATABASE=/tmp/opencode/hiervault_vuln.db .venv/bin/python run.py
```

Open `http://127.0.0.1:5000`. Every seeded account uses password `Demo@12345`.

### Seeded accounts and items

| Users | Department | Clearance | Integrity | Role |
|---|---|---:|---:|---|
| `public_user` | Finance | 0 (Public) | 0 | user |
| `internal_user` | Finance | 1 (Internal) | 1 | user |
| `conf_user` | Intelligence | 2 (Confidential) | 1 | user |
| `secret_user` | Intelligence | 3 (Secret) | 2 | user |
| `admin` | Administration | 1 (Internal) | 1 | admin |
| `officer` | Intelligence | 3 (Secret) | 2 | officer |

| Items | Department | Classification | Integrity |
|---|---|---:|---:|
| 1 — Office hours notice | Finance | 0 (Public) | 0 |
| 2 — Internal memo | Finance | 1 (Internal) | 1 |
| 3 — Threat assessment | Intelligence | 2 (Confidential) | 1 |
| 4 — Master API key | Intelligence | 3 (Secret) | 2 |
| 5 — Declassification log | Administration | 1 (Internal) | 2 |

On a fresh seed, departments are created alphabetically: `Administration = 1`, `Finance = 2`, `Intelligence = 3`.

## Summary

| ID | Vulnerability | Primary owner | Main files | Demo |
|---|---|---|---|---|
| VULN-01 | IDOR / access-policy bypass (view, edit, download, revoke, view caps) | Ahsan | `app/access.py`, `app/vault.py` | `demo/01_idor.py` |
| VULN-02 | Plaintext storage / no encryption at rest | Ahsan | `app/crypto.py` | `demo/02_plaintext_db.py` |
| VULN-03 | Biba write-up (low-integrity user edits high-integrity item) | Ahsan | `app/access.py`, `app/vault.py` | `demo/06_biba_write_up.py` |
| VULN-04 | Weak admin validation and self-escalation | Ahsan | `app/access.py` | Manual |
| VULN-05 | SQL injection in search | Ahsan + Kundi | `app/vault.py`, `app/db.py` | Manual |
| VULN-06 | SQL injection in login, verbose SQL errors, MD5 passwords | Amina | `app/auth.py` | `demo/03_sqli.py` |
| VULN-07 | Brute force: no lockout, no rate limit | Amina | `app/auth.py` | `demo/04_bruteforce.py` |
| VULN-08 | Replay attack / API signature enforcement disabled | Amina | `app/security.py` | `demo/07_replay.py` |
| VULN-09 | CSRF protection disabled and weak session-cookie flags | Amina | `app/security.py`, `app/auth.py` | Manual |
| VULN-10 | Audit log tampering / no HMAC chain | Kundi | `app/audit.py` | `demo/05_audit_tamper.py` |

The shared mode switch lives in `app/security.py`:

- `configured_mode()` parses `SECURE_MODE`; only explicit `0`/`false`/`no`/`off` select the vulnerable build.
- A blank value is kept only for historical test compatibility and prints a warning before running vulnerable.
- Any other value is a startup error.

All modules call `secure_mode()` before deciding whether to enforce a control, which is why one environment variable disables several protections at once.

---

# Ahsan — Backend, access control and encryption

## VULN-01 — IDOR / access-policy bypass

**Demo:** `demo/01_idor.py`
**Files:** `app/access.py` (`check_access`), `app/vault.py` (`serve_authorized_item`, `edit_item`, `revoke_item`, `download_item`)

### How it is made

`check_access()` starts with this branch:

```python
if not secure_mode() and not ignore_mode:
    return _allow()
```

So in vulnerable mode `check_access()` allows every authenticated user to act on every existing item. Route decorators such as `@role_required("officer")` for declassify and `@role_required("admin")` for the admin console remain active, and Public accounts still cannot create items. The dashboard calls `check_access(..., ignore_mode=True)` to keep the **list** filtered, which makes this a UI-only restriction: hidden items can still be fetched by URL.

### How it works

- `check_access()` skips Bell-LaPadula (no read-up, no write-down), Biba (no write-up), department need-to-know, grants, revocation, expiry, and view-cap checks.
- `serve_authorized_item()` also consumes views only when `secure_mode()` is true, so view caps are not counted.
- `revoke_item()` wraps `check_revoke()` in `if secure_mode():`, so any logged-in user can revoke any item by direct POST.
- `declassify()` skips both the policy check and the "must lower classification" guard in vulnerable mode.
- Public accounts still cannot create items because `can_create_items()` is checked in both modes, but direct edit/revoke requests bypass policy while the UI hides those buttons.
- There is no admin content-access bypass even in secure mode; roles only control admin/officer actions, not item clearance.

### How to use it against the app

Log in as `public_user` and request item 4 (Secret, Intelligence):

```bash
curl -sS -c /tmp/opencode/hv.cookies \
  -H 'Content-Type: application/json' \
  -d '{"username":"public_user","password":"Demo@12345"}' \
  http://127.0.0.1:5000/login

curl -i -b /tmp/opencode/hv.cookies \
  -H 'Accept: application/json' \
  http://127.0.0.1:5000/items/4
```

In vulnerable mode the response is `200` and contains the Secret item content. The same works for `/items/4/download`. Changing the id in the browser URL is the classic IDOR attack.

For a revoke bypass, log in as any user and POST to `/items/<id>/revoke`; in vulnerable mode it succeeds without ownership, clearance, or role checks.

### Secure-mode defence

`check_access()` enforces, in order:

1. Valid session and item.
2. Officer-only declassification.
3. No read-up: `user.clearance >= item.classification`.
4. Need-to-know: same department or explicit `grants` row.
5. Not revoked, not expired, view cap respected.
6. For edits: Public accounts denied, no write-down, Biba no write-up.

Denials are logged as the relevant `*_DENIED` / `DENIED` audit event, and the HTML page returns a generic 403.

---

## VULN-02 — Plaintext storage / no encryption at rest

**Demo:** `demo/02_plaintext_db.py`
**File:** `app/crypto.py` (`encrypt_item`, `decrypt_item`)

### How it is made

In vulnerable mode, encryption returns the content unchanged with no key material:

```python
if not secure_mode():
    return {"ciphertext": plaintext, "nonce": b"", "wrapped_key": b"", "wrap_nonce": b""}
```

`decrypt_item()` similarly returns `item_row["ciphertext"]` directly.

### How it works

Item content is stored in the `items.ciphertext` column as raw bytes. Anyone who obtains the SQLite file can read every secret without starting the app, logging in, or knowing `MASTER_KEY`. Passwords are also stored as unsalted MD5 in vulnerable mode (see VULN-06), so a stolen DB exposes weak credential hashes too.

### How to use it against the app

With the vulnerable database seeded, read the table directly:

```bash
.venv/bin/python - <<'PY'
import sqlite3

conn = sqlite3.connect("/tmp/opencode/hiervault_vuln.db")
for title, content in conn.execute("SELECT title, ciphertext FROM items"):
    print(f"{title}: {content[:80]!r}")
PY
```

The "Master API key" row shows plaintext bytes (for example `b'sk-live-...'`).

### Secure-mode defence

- Each item gets a random AES-256 data key.
- Content is encrypted with AES-256-GCM using a fresh 96-bit nonce.
- The data key is wrapped with `MASTER_KEY` via AES-256-GCM.
- `item_id` and `classification` are bound as GCM associated data (AAD), so copying ciphertext between rows or changing a classification column fails authentication.
- Insert + encryption happen in one transaction; decryption failures release no plaintext.
- Seed passwords use Argon2id with unique salts.

---

## VULN-03 — Biba write-up

**Demo:** `demo/06_biba_write_up.py`
**Files:** `app/access.py` (`check_access` edit branch), `app/vault.py` (`edit_item`)

### How it is made

Because `check_access()` returns allowed in vulnerable mode, the edit branch that enforces Biba's no-write-up rule never runs:

```python
if user["integrity"] < item["integrity"]:
    return _deny("no write-up (Biba): integrity %d < item integrity %d" % ...)
```

### How it works

A lower-integrity user can modify a higher-integrity record, meaning low-trust data can corrupt an official record. In the demo:

- `internal_user` has integrity **1**.
- Item 5, "Declassification log", has integrity **2**.
- The demo adds a `grants` row first so that in secure mode the only remaining blocker is Biba, not need-to-know.

### How to use it against the app

Run the demo, or do it manually against the vulnerable server:

```bash
curl -sS -c /tmp/opencode/hv2.cookies \
  -H 'Content-Type: application/json' \
  -d '{"username":"internal_user","password":"Demo@12345"}' \
  http://127.0.0.1:5000/login

curl -i -b /tmp/opencode/hv2.cookies \
  -H 'Content-Type: application/json' \
  -d '{"content":"tampered by a lower-integrity user"}' \
  http://127.0.0.1:5000/items/5/edit
```

In vulnerable mode the POST returns `200` (or redirects for form data) and item 5 is overwritten. In secure mode the same request is denied with 403 and logged as `EDIT_DENIED`; even with the grant, `internal_user` cannot write to integrity 2.

### Secure-mode defence

Biba integrity rule: `user.integrity >= item.integrity` is required for edits, alongside no write-down (`user.clearance <= item.classification`) and Public-account read-only enforcement.

---

## VULN-04 — Weak admin validation and self-escalation

**Manual:** no dedicated demo script
**File:** `app/access.py` (`admin_create_user`, `admin_change_clearance`, `admin_change_department`)

### How it is made

Admin route validation is wrapped in `if secure_mode():`. In vulnerable mode the `check_admin_target()` self/higher-clearance guards and role/format validation are skipped. Numeric fields accept values up to `10 ** 6` instead of the real clearance/integrity limits.

### How it works

In vulnerable mode an authenticated admin can:

- Change their **own** clearance or department.
- Modify an account that has higher clearance than the admin.
- Create users with arbitrary role strings (including `officer`) and out-of-range clearance/integrity values.
- Skip username/password format checks.
- Skip target/department existence validation for clearance/department changes.

The admin still needs an admin session because `@role_required("admin")` remains enforced, and CSRF is also disabled in vulnerable mode (VULN-09).

### How to use it against the app

Log in as `admin`, raise own clearance to 3, move self to Intelligence (department id 3 in a fresh seed), then read the Secret item 4:

```bash
curl -sS -c /tmp/opencode/hvadmin.cookies \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"Demo@12345"}' \
  http://127.0.0.1:5000/login

curl -sS -b /tmp/opencode/hvadmin.cookies \
  -H 'Content-Type: application/json' \
  -d '{"clearance":3}' \
  http://127.0.0.1:5000/admin/users/5/clearance

curl -sS -b /tmp/opencode/hvadmin.cookies \
  -H 'Content-Type: application/json' \
  -d '{"department_id":3}' \
  http://127.0.0.1:5000/admin/users/5/department

curl -sS -b /tmp/opencode/hvadmin.cookies \
  -H 'Accept: application/json' \
  http://127.0.0.1:5000/items/4
```

Admin can also create an officer account directly in vulnerable mode:

```bash
curl -sS -b /tmp/opencode/hvadmin.cookies \
  -H 'Content-Type: application/json' \
  -d '{"username":"new_officer","password":"longenough1","department_id":3,"clearance":3,"integrity":2,"role":"officer"}' \
  http://127.0.0.1:5000/admin/users
```

### Secure-mode defence

- Admin cannot change their own clearance or department.
- Admin cannot modify users with higher clearance than themselves.
- New users are validated for username format, password length, valid role, department existence, and unique username.
- Admins cannot create `officer` accounts or grant clearance/integrity above their own.
- Every change is written to the audit log.

---

## VULN-05 — SQL injection in search

**Manual:** no dedicated demo script (the search counterpart to VULN-06)
**Files:** `app/vault.py` (`run_search_by_mode`), `app/db.py` (`search_items_vulnerable`) — route layer owned by Ahsan, query helper by Kundi

### How it is made

In vulnerable mode the search term is pasted directly into the SQL string:

```python
sql = f"SELECT * FROM items WHERE revoked = 0 AND title LIKE '%{term}%' ORDER BY id"
```

and `db.search_items_vulnerable(term)` builds the same query. The search page also displays the raw SQL query in vulnerable mode.

### How it works

`/search?q=...` accepts attacker-controlled SQL inside the `LIKE` pattern. The results are also not filtered by `check_access()` in vulnerable mode, so injection can reveal rows the user should not see. A tautology such as `' OR 1=1 --` comments out the rest of the query and returns every non-revoked item. More advanced UNION-based payloads can be used to read other tables depending on column alignment.

### How to use it against the app

Log in as any user (for example `public_user`) and submit:

```bash
curl -sS -b /tmp/opencode/hv.cookies \
  --get --data-urlencode "q=' OR 1=1 --" \
  http://127.0.0.1:5000/search
```

The response lists items the user would not normally see (such as Secret items) and shows the constructed query. Normal search terms like `memo` also work; the attack is that the term is executable SQL.

### Secure-mode defence

`db.search_items_safe()` uses a parameterized `LIKE ?` query, then `app/vault.py` filters every returned item through `check_access(..., "view")` before showing results.

---

# Amina — Authentication, security controls and demos

## VULN-06 — Login SQL injection, verbose SQL errors, and MD5 passwords

**Demo:** `demo/03_sqli.py`
**File:** `app/auth.py` (`login_vulnerable`, `hash_password`, `_md5_hex`)

### How it is made

Three weaknesses are combined in vulnerable mode:

1. The login query is built with string formatting:
   ```python
   sql = "SELECT * FROM users WHERE username = '%s' AND password_hash = '%s'" % (
       username, hash_password(password))
   ```
2. Failed queries return the raw SQL error and constructed query in a 500 response.
3. `hash_password()` returns unsalted MD5 in vulnerable mode instead of Argon2id; this also matches the vulnerable login query and makes offline cracking fast if the DB is stolen.

### How it works

The username is injected into the `WHERE` clause. `admin' --` comments out the password comparison and logs in as `admin`. `' OR '1'='1' --` makes the condition true and returns the first matching user row. No password is required.

### How to use it against the app

With the vulnerable server running:

```bash
curl -i -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin' --\",\"password\":\"wrong\"}" \
  http://127.0.0.1:5000/login

curl -i -H 'Content-Type: application/json' \
  -d "{\"username\":\"' OR '1'='1' --\",\"password\":\"wrong\"}" \
  http://127.0.0.1:5000/login
```

Both log in successfully. Send a malformed quote such as `'` with no comment to see a verbose 500 containing the SQL statement and database error.

### Secure-mode defence

- Parameterized lookup via `db.get_user_by_username()`.
- Argon2id with per-password random salts; old MD5 hashes are upgraded after a valid secure login.
- Generic `Invalid username or password.` response, dummy Argon2 verification for unknown users, and no SQL details in errors.
- Failed attempts are rate-limited and logged.

---

## VULN-07 — Brute force: no lockout and no rate limit

**Demo:** `demo/04_bruteforce.py`
**File:** `app/auth.py` (`login_vulnerable`, `rate_limit`, `SlidingWindowLimiter`)

### How it is made

- The rate-limit decorator only acts when `secure_mode()` is true.
- `login_vulnerable()` never checks `locked_until`, never increments `failed_attempts`, and never enforces a lockout.
- Password hashes are MD5 in vulnerable mode, making guesses fast.

### How it works

An attacker can send unlimited password guesses against any username. In secure mode, 5 failed attempts lock the account for 5 minutes (responses switch to 423), and the per-IP limiter returns 429 after the configured login limit.

### How to use it against the app

Run `demo/04_bruteforce.py`; it tries a short common-password list against `public_user`. In vulnerable mode every guess gets a normal 401 and continues, and the correct password still logs in afterwards. In secure mode the account is locked after five failures and even the correct password returns 423.

Manual pattern:

```bash
for guess in 123456 password qwerty letmein admin123; do
  curl -sS -o /dev/null -w "%{http_code}\n" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"public_user\",\"password\":\"$guess\"}" \
    http://127.0.0.1:5000/login
done
```

### Secure-mode defence

- Argon2id slows each guess.
- Five failed attempts lock the account for five minutes (`ACCOUNT_LOCKED` audit event).
- Per-IP sliding-window rate limiter rejects floods with 429 and logs `RATE_LIMITED`.
- Accepted trade-off: lockout can be used to deny service to a legitimate user, and a locked response reveals the username exists.

---

## VULN-08 — Replay attack / API signature enforcement disabled

**Demo:** `demo/07_replay.py`
**File:** `app/security.py` (`require_signed`, `sign_request`)

### How it is made

The `/api/...` routes are decorated with `@require_signed`, but its first action in vulnerable mode is:

```python
if not secure_mode():
    return view(*args, **kwargs)
```

So no signature, timestamp, or nonce is ever checked in vulnerable mode.

### How it works

In secure mode an API client must send:

- `X-Timestamp`: unix seconds within a 30-second window
- `X-Nonce`: random hex (16–64 chars), used once
- `X-Signature`: HMAC-SHA256 using the session's `request_key` over method, path+query, timestamp, nonce, and body hash

The nonce is stored in a database table with a primary key, so the second use fails. In vulnerable mode the decorator does nothing: a captured request can be replayed forever, and authenticated callers do not need to sign API requests at all.

### How to use it against the app

Run `demo/07_replay.py`. It logs in as `secret_user`, captures one signed `GET /api/items/4` request, and sends the same copy three times:

- `SECURE_MODE=0`: all three return `200`.
- `SECURE_MODE=1`: `200`, then `401`, `401`; the rejections are logged as `REPLAY_REJECTED` with detail `replay detected (nonce already used)`.

Manual unsigned call in vulnerable mode (after login cookie):

```bash
curl -sS -b /tmp/opencode/hv.cookies \
  -H 'Accept: application/json' \
  http://127.0.0.1:5000/api/items/1
```

### Secure-mode defence

Signature verification uses constant-time comparison before touching the nonce table; stale/future timestamps are rejected; nonces are single-use through the primary key; old nonces are purged. Failures are audited.

---

## VULN-09 — CSRF protection disabled and weak session-cookie flags

**Manual:** no dedicated demo script
**Files:** `app/security.py` (`csrf_protect`), `app/auth.py` (`csrf_guard`, `set_session_cookie`)

### How it is made

- `csrf_protect()` is a no-op unless `secure_mode()` is true.
- The global `csrf_guard` returns immediately when not in secure mode.
- `set_session_cookie()` disables `HttpOnly`, `SameSite`, and `Secure` in vulnerable mode:

```python
httponly=secure,
samesite="Lax" if secure else None,
secure=secure and (...)
```

- The cross-site login `Origin` / `Sec-Fetch-Site` check also runs only in secure mode.

### How it works

A logged-in user's browser normally attaches the session cookie to requests, and the vulnerable app sets neither `HttpOnly` nor `SameSite` nor checks CSRF tokens. In vulnerable mode the app does not require a CSRF token or reject cross-site form posts, so any browser/client that sends the cookie on a cross-site request can perform actions such as revoke, edit, or admin changes using the victim's session. JavaScript can also read the cookie because it is not `HttpOnly`. Modern browsers may default an unspecified `SameSite` to `Lax`, but the app should not rely on that; the token check and `SameSite`/`HttpOnly` flags are the real defence.

### How to use it against the app

Any state-changing route works without a CSRF token in vulnerable mode. For example, after logging in as `internal_user`, this POST succeeds without `csrf_token`:

```bash
curl -i -b /tmp/opencode/hv2.cookies \
  -H 'Content-Type: application/json' \
  -d '{"content":"changed without a CSRF token"}' \
  http://127.0.0.1:5000/items/2/edit
```

In secure mode the same request returns 403 `CSRF token missing or invalid.` and logs `CSRF_REJECTED`; the victim's page supplies a token via the form/header.

### Secure-mode defence

- Per-session CSRF token required for unsafe HTML form requests (form field or `X-CSRF-Token`), checked with constant-time comparison. The login route uses `Origin`/`Sec-Fetch-Site` checks instead of a token; `/api/` routes use HMAC signatures (and are GET-only).
- `session` cookie is `HttpOnly` and `SameSite=Lax`; set `COOKIE_SECURE=1` when serving HTTPS.
- Secure mode rejects cross-site browser login POSTs via `Origin`/`Sec-Fetch-Site`.

---

# Kundi — Database, audit chain and UI

## VULN-10 — Audit log tampering / no HMAC chain

**Demo:** `demo/05_audit_tamper.py`
**File:** `app/audit.py` (`log_event`, `verify_chain`), `app/templates/audit_verify.html` (UI status)

### How it is made

In vulnerable mode `log_event()` writes rows with empty chain fields:

```python
if not secure_mode():
    db.execute(
        "INSERT INTO audit_log(ts,user_id,action,item_id,result,detail,prev_hash,tag)"
        " VALUES (?,?,?,?,?,?,?,?)", (..., "", ""))
    return
```

and `verify_chain()` immediately reports success:

```python
if not secure_mode():
    return {"ok": True, "first_broken_id": None, "checked": len(rows)}
```

### How it works

The audit table is ordinary mutable data. Anyone with database access — or any app path that can run SQL — can update, delete, or insert audit rows after the fact. There is no HMAC tag, no previous-hash linkage, no ratcheting key, and no checkpoint, so `verify_chain()` cannot detect changes. The audit page displays the vulnerable status ("Rows can be edited undetected" / "Unchained in demo mode").

The UI is only a display layer here; the actual weakness is the missing chain in the audit backend. The dashboard and audit pages still call the same routines in both modes.

### How to use it against the app

Run `demo/05_audit_tamper.py`. It writes six entries, verifies the log, edits row 3 to `nothing happened here`, and verifies again:

- `SECURE_MODE=0`: `verify_chain()` still says `ok: True`; the edit is invisible.
- `SECURE_MODE=1`: `verify_chain()` reports `ok: False` and the first broken row id.

Manual tampering against a vulnerable DB:

```bash
.venv/bin/python - <<'PY'
import sqlite3

conn = sqlite3.connect("/tmp/opencode/hiervault_vuln.db")
conn.execute("UPDATE audit_log SET detail = 'nothing happened here' WHERE id = 3")
conn.commit()
PY
```

Then open `/audit/verify` as admin/officer. The page shows chain status "Disabled" and the warning "Verification unavailable. Demo entries have no authentication tags." Its JSON response (`Accept: application/json`) still comes from `verify_chain()` and returns `{"ok": true, ...}`, because in vulnerable mode the function reports success when there is no chain to verify.

### Secure-mode defence

Each secure-mode entry is sealed and the key ratchets forward:

```text
Tag_i   = HMAC-SHA256(K_i, entry_i || Tag_{i-1})
K_{i+1} = SHA256(K_i || "ratchet")
```

- Only the current ratcheted key is stored server-side in `<db>.auditkey`; old keys are discarded, giving forward security against later state-file theft (subject to the classroom limit that `AUDIT_SEED` remains in `.env` for demo convenience).
- `verify_chain(seed=...)` replays from `K_0 = SHA256(AUDIT_SEED)` and HMACs every row in order.
- Periodic checkpoints (`<db>.checkpoint`) and the key counter detect deletion/truncation of the newest rows.
- Concurrent writers are serialized with a lock, and audit failures are visible on `/audit/verify`.

### Classroom limitation (honest viva point)

Because the demo stores `AUDIT_SEED` in `.env`, someone who reads `.env` can rebuild all keys and forge the whole chain. The chain still gives tamper and truncation detection; full forward security requires keeping the seed offline/with an auditor and removing it from the server after startup.

---

# Cross-layer notes for the team

## Why the dashboard is not protection

The dashboard hides items by calling `check_access(..., ignore_mode=True)`, and the UI hides buttons for actions the policy denies. That is **only UI filtering**. In `SECURE_MODE=0`, direct URLs still execute because the route handlers call `check_access()` without `ignore_mode` and get `_allow()`. This is deliberate for the "UI-only protection" demo.

## Why the mode switch can break a database

Vulnerable mode stores plaintext and MD5 hashes; secure mode expects AES-GCM ciphertext and Argon2id hashes. Opening a vulnerable database in secure mode causes decryption failures and broken audit verification; opening a secure database in vulnerable mode breaks MD5 login expectations. Use separate DB files per mode and never switch modes on the same DB. To reset a demo DB, delete the DB plus `.auditkey` and `.checkpoint`, then re-seed.

## Demo command checklist

```bash
# Each script runs vulnerable then secure against fresh temporary databases
.venv/bin/python demo/01_idor.py
.venv/bin/python demo/02_plaintext_db.py
.venv/bin/python demo/03_sqli.py
.venv/bin/python demo/04_bruteforce.py
.venv/bin/python demo/05_audit_tamper.py
.venv/bin/python demo/06_biba_write_up.py
.venv/bin/python demo/07_replay.py
```

For each script, the vulnerable half demonstrates the attack succeeding; the secure half demonstrates the defence blocking it and the audit log recording the relevant denial/event.
