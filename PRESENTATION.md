# HierVault — Presentation Brief (for a university Information Security evaluation)

This file is a **brief for a presentation-generating AI or for a presenter**, not a slide-by-slide
script. It gives the exact claims, algorithms, file/function evidence, narrative flow, limitations
and a ready-to-paste prompt. Use it to produce a clear university presentation grounded in the real
code.

---

## 1. Audience, goal and non-negotiables

**Audience:** university Information Security examiner/teacher and classmates.

**What the teacher is evaluating:**
- Security techniques actually implemented (not just named).
- How the design protects **confidentiality**, **integrity**, and **availability** (CIA triad).
- Understanding of **encryption algorithms** and **hashing techniques**, including why each was
  chosen and what it does/does not protect.
- Honest reasoning about threats, failure behaviour and residual risk.

**Goal of the presentation:** convince the audience that HierVault is a coherent teaching prototype
with real, verifiable controls, while clearly acknowledging its deliberate vulnerable mode and
classroom limitations.

**Non-negotiables for any generated slides/material:**
- Every claim must map to an exact file/functions listed here. **Do not invent features** (no
  JWT/SSO/MFA/OAuth, no TLS termination, no hardware HSM, no Redis, no multi-node clustering, no
  audit log digital signatures other than the stated HMAC chain).
- Prefer **diagrams and short evidence tables over walls of text**.
- Show **one strong before/after attack story in detail** (IDOR or replay) instead of listing seven
  attacks superficially; the rest can be one table.
- State **limitations explicitly** — examiners reward honesty.
- Use the revised member attribution below.
- Mention `SECURE_MODE=0` is an **intentional classroom teaching mode**, never a production option.

---

## 2. Verified security coverage (exact claims and evidence)

### 2.1 Confidentiality

| Control | Exact implementation and why |
|---|---|
| **Access-control policy (Bell-LaPadula + compartments + grants)** | `app/access.py:check_access` (pure `Decision(allowed, reason)`). Enforces `user.clearance >= item.classification` (no read-up), same `department_id` or a row in `grants` (need-to-know), `revoked = 0`, not expired, and `views < view_cap` for view/download. An `admin` role is not a clearance bypass. Applied by the single delivery path `app/vault.py:serve_authorized_item` for HTML view, download, and both API mirrors. |
| **Public account limits (creation blocked; secure-mode edit/revoke denied)** | `app/access.py:can_create_items`, `check_create`, `check_access("edit")`, `check_revoke`: Public-clearance accounts cannot create items in either mode; secure mode also denies direct edit/revoke. The UI hides create/edit/revoke controls in both modes, while `SECURE_MODE=0` intentionally bypasses direct edit/revoke routes (creation stays blocked). |
| **Envelope encryption** | `app/crypto.py:encrypt_item`, `decrypt_item`, `item_aad`, `decode_master_key`. **AES-256-GCM** with a fresh random 256-bit data key per item and a fresh 96-bit nonce for content; the data key is wrapped with `MASTER_KEY` (valid 32-byte Base64) using AES-256-GCM with its own fresh 96-bit nonce. `item_aad = f"{item_id}:{classification}"` is GCM associated data for both operations, binding ciphertext to row identity and classification. Tag failure raises `DecryptionError` (fail closed). |
| **Server-side opaque sessions** | `app/auth.py:create_session`, `load_session`, `hash_session_id`: cookie `hv_session` carries a random `secrets.token_urlsafe(32)` id; SQLite stores only its SHA-256. 1-hour expiry enforced fail-closed; new session id on every login; `HttpOnly`, `SameSite=Lax`, `Secure` when HTTPS or `COOKIE_SECURE=1`. `current_user` re-reads the user each request and never exposes `password_hash`. |
| **Password hashing** | `app/auth.py:hash_password` / `verify_password`: **Argon2id** (per-password random salt, memory-hard, `time_cost=3`, `memory_cost=65536 KiB`, `parallelism=4` by default, overridable for tests via `ARGON2_TIME_COST`/`ARGON2_MEMORY_COST`/`ARGON2_PARALLELISM`). Legacy MD5 support exists only for the vulnerable demo/migration and is rehashed after valid login (`needs_rehash`). `dummy_verify` runs comparable hashing for unknown users. |
| **No-store caching and headers** | `app/__init__.py:add_security_headers`: CSP `frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, and `Cache-Control: no-store` on every response including downloads. |
| **Generic errors & validation** | `app/__init__.py:handle_http_error`, `handle_unhandled_error`; `app/vault.py:deny_access` (detailed reasons go to audit log, HTML gets generic 403); `app/security.py:body_fields`, `whole_number`; `app/__init__.py:validate_row_ids` rejects ids beyond SQLite's 64-bit range; `MAX_CONTENT_LENGTH = 1 MB`. |

### 2.2 Integrity

| Control | Exact implementation and why |
|---|---|
| **Authenticated encryption** | AES-256-GCM's authentication tag (ciphertext includes the tag) authenticates both content and AAD (`item_id:classification`). Swapping ciphertext between rows, editing the classification column, or corrupting the wrapped key makes `decrypt_item` raise `DecryptionError` before plaintext is released. |
| **Biba no write-up + Bell-LaPadula no write-down** | `app/access.py:check_access(..., "edit")` denies edits when `user.integrity < item.integrity` (no write-up) or `item.classification < user.clearance` (no write-down), plus the Public-account edit denial when policy is evaluated. `check_create` requires new items to match the creator's clearance and not exceed the creator's integrity. |
| **Transactional sealing** | `app/crypto.py:save_item` inserts the row and seals content in one SQLite transaction; failure rolls back, leaving no empty item. `update_item_content` and `declassify_item` use `_lock_item_row` (`BEGIN IMMEDIATE`) and compare the authorized snapshot (`classification`, `department_id`, `integrity`, `revoked`) with `expected=item`; a concurrent change raises `ItemChanged` → HTTP 409. `declassify_item` decrypts under the old label (refusing tampered records) and re-seals under the new label in the same transaction. |
| **Tamper-evident audit log (key-evolving HMAC chain — original contribution)** | `app/audit.py:log_event`, `_ratchet`, `_store_state`, `_current_key`, `verify_chain`. Each row stores `prev_hash = Tag_{i-1}` and `Tag_i = HMAC-SHA256(K_i, entry_i || Tag_{i-1})`, with `K_0 = SHA-256(AUDIT_SEED)` and `K_{i+1} = SHA-256(K_i || "ratchet")`. Only the current key is kept in `<db>.auditkey` (mode 0600, written via temp file + fsync + `os.replace`) and overwritten after every entry. A process lock serializes writers and verification. Checkpoints (`<db>.checkpoint`, every 5 entries) plus the key counter detect tail deletion/truncation, including wiping the whole table. |
| **Replay protection on API calls (original contribution)** | `app/security.py:sign_request`, `@require_signed`. Requires `X-Timestamp`, `X-Nonce` (16–64 lowercase hex) and `X-Signature = HMAC-SHA256(session.request_key, METHOD \n PATH?QUERY \n timestamp \n nonce \n SHA-256_hex(body))`. Rejects missing/malformed headers, bad signature, timestamp outside ±30 s, and already-used nonces. The nonce is inserted into `nonces` (primary key) only after signature verification, so reuse is atomic and unauthenticated clients cannot fill the table; old nonces are purged. Rejections log `REPLAY_REJECTED`. |
| **CSRF protection** | `app/security.py:csrf_token`, `check_csrf`, `csrf_protect`, `reject_csrf` plus the global `app/auth.py:csrf_guard` hook. Session-bound random token compared with `hmac.compare_digest`; applied to authenticated unsafe HTML methods in secure mode; `/api/...` uses signed replay protection instead. Login has no session yet and uses same-site `Origin`/`Sec-Fetch-Site` checks. |
| **Input integrity** | Form/JSON parity via `body_fields` (rejects non-dict JSON and lone Unicode surrogates); `whole_number` rejects booleans, floats and out-of-range values; `safe_next_url` blocks open redirects; admin actions are validated and audited. |

### 2.3 Availability and safe failure

| Control | Exact implementation and why |
|---|---|
| **Account lockout** | `app/auth.py:record_failed_login`, `login_secure`: 5 failed attempts → 300-second lock (`locked_until`). Counting runs in a `BEGIN IMMEDIATE` transaction; the success reset is conditional on the verified hash still being current and the account unlocked, so concurrent attempts cannot bypass the threshold or clear a lock. Locked accounts return 423 before password verification. |
| **Per-IP rate limiting** | `app/auth.py:SlidingWindowLimiter`, `@rate_limit`: 10 login POSTs per 60 s per IP (`remote_addr` only; ignores attacker-controlled `X-Forwarded-For`). Monotonic time, thread-safe, memory bounded to ~10 000 keys, blocks do not extend the block, and `RATE_LIMITED` audit logging is throttled once per window. Returns 429 with `Retry-After`. |
| **Atomic view budget** | `app/db.py:consume_view`: one conditional `UPDATE items SET views = views + 1 WHERE id=? AND revoked=0 AND (expires_at IS NULL OR expires_at >= ?) AND (view_cap IS NULL OR views < view_cap)`; success is `rowcount == 1`. Decryption happens **before** consuming a view (`serve_authorized_item`), so a corrupt item never spends the user's budget. |
| **Startup fail-fast** | `app/__init__.py:create_app` + `app/security.py:configured_mode`: defaults to secure; accepts `1/true/yes/on` and `0/false/no/off`; rejects any other value; explicitly blank warns and selects the legacy vulnerable demo. Secure mode requires `MASTER_KEY` and `AUDIT_SEED` at startup and validates the 32-byte key; missing `SECRET_KEY` falls back to a random per-process key. |
| **Safe failure** | Malformed sessions/expiry log the user out (`load_session`); corrupted ciphertext returns a fixed-message 500 ("Item integrity check failed. Contact an administrator.") without plaintext or view consumption; unhandled exceptions are logged server-side and return a generic HTML/JSON error; `run.py` enables Flask debug only when `FLASK_DEBUG=1` in vulnerable mode. |
| **Denial-of-service limits** | Request body cap 1 MB; nonce cleanup; bounded limiter memory; limited audit output (recent 200 entries; sanitized/truncated fields). |

### 2.4 Hashing vs encryption — say this distinction clearly

- **AES-256-GCM (encryption, reversible with key):** used for item content and wrapping per-item
  data keys; provides confidentiality **and** integrity/authenticity via the GCM tag and AAD.
- **Argon2id (password hashing, one-way, salted, memory-hard):** used to store passwords; slow and
  memory-heavy to resist offline guessing, even with a copy of the database.
- **SHA-256 (fast one-way hash):** used for session-id storage (`hash_session_id`), seed-to-key
  derivation (`_seed_key`), the audit key ratchet (`_ratchet`), and body hashing inside the HMAC
  request signature. It is **not** used for passwords.
- **HMAC-SHA256 (keyed integrity/authenticity):** used for audit tags and API request signatures.
  HMAC is not encryption; it proves the message was produced by someone holding the key.
- **MD5 (intentionally weak demo only):** used in `SECURE_MODE=0` to show the contrast; never in
  secure mode.

---

## 3. Narrative flow the presentation must follow

Use these eight beats in order. Each beat lists the claim and evidence to show.

### Beat 1 — Problem and threat model
- Problem: a small organisation stores documents at different sensitivity/trust levels; users belong
  to departments and have clearance, integrity and roles (`user`, `admin`, `officer`).
- Attackers considered (from `docs/stride.md`): unauthenticated outsider; curious/malicious
  low-clearance insider; attacker with a stolen copy of the SQLite file; attacker who captured a
  valid API request.
- STRIDE mapping headline: spoofing (login/SQLi), tampering (DB edits/replay), repudiation (audit
  log edits), information disclosure (IDOR/plaintext DB/verbose errors), denial of service
  (brute force/nonce table), elevation of privilege (Biba write-up/admin grants).
- Deliberate teaching switch: `SECURE_MODE=1` (default) vs `SECURE_MODE=0` (intentionally vulnerable
  before/after demos). Never present mode 0 as a feature for production.

### Beat 2 — Architecture and request flow
- Diagram: browser/API → Flask blueprints (`auth`, `access`, `vault`, `audit`) → policy
  (`app/access.py`) → crypto service (`app/crypto.py`) / database (`app/db.py`) → audit
  (`app/audit.py`) → SQLite + sidecar state/checkpoint files.
- Show the canonical flow from `app/vault.py:serve_authorized_item`:
  `authenticate (@login_required) → authorize (check_access) → decrypt/verify (load_item_plaintext)
  → consume view (db.consume_view) → audit (log_security_event → audit.log_event) → respond`.
- Highlight the 9-file layout and responsibility split (section 5 below).

### Beat 3 — Confidentiality controls
- Access-control lattice: clearance 0 Public..3 Secret, integrity 0 Low..2 High, departments +
  explicit grants, roles; rule order in `app/access.py:check_access`; Public can't create, and
  secure mode denies direct edit/revoke (vulnerable mode intentionally bypasses direct edit/revoke).
- Envelope encryption diagram: `MASTER_KEY` wraps a per-item 256-bit data key with AES-256-GCM;
  data key encrypts content with AES-256-GCM; separate 96-bit nonces; AAD = `item_id:classification`;
  ciphertext + wrapped key stored in `items`. Show why swapped ciphertext or edited classification
  fails tag verification.
- Sessions/cookies and Argon2id password storage; headers and no-store caching.

### Beat 4 — Integrity controls
- Biba no write-up + Bell-LaPadula no write-down on edits; create policy; officer-only declassification.
- Transactional sealing, `BEGIN IMMEDIATE` writer lock, snapshot check (`ItemChanged` → 409),
  atomic `consume_view`.
- Audit chain diagram: rows linked by `prev_hash`; tags keyed by ratcheted keys `K_0..K_i`;
  `K_{i+1} = SHA-256(K_i || "ratchet")`; current key stored in `<db>.auditkey`; checkpoints every
  5 rows in `<db>.checkpoint`; `verify_chain` replays and detects edit/delete/reorder/truncation.
- Replay protection diagram/equation: signed fields and the nonce primary-key insert; signature
  verified before nonce stored; ±30 s window.

### Beat 5 — Availability / safe-failure controls
- Availability here means staying usable and safe under abuse/failure: rate limiting + time-limited
  lockout (not permanent denial), transactional counters, atomic view budget, fail-closed decryption
  and session expiry, generic errors, startup validation, 1 MB body cap, nonce cleanup, bounded
  limiter memory.
- Explain failure modes: wrong tag → 500 no plaintext; stale edit → 409; replay → 401 +
  `REPLAY_REJECTED`; lockout → 423; rate limit → 429 + `Retry-After`; malformed input → 400; missing
  item → 404.

### Beat 6 — Cryptography and hashing choices
- Table of algorithms and rationale (from §2.4): AES-256-GCM; HMAC-SHA256; Argon2id with salt; SHA-256
  for session hashing/ratchet/seed derivation/body digest; MD5 only as intentional weak demo.
- Explicitly state key sizes/parameters: 256-bit data key and master key; 96-bit GCM nonce freshly
  generated per operation; GCM 128-bit authentication tag (via `cryptography` AESGCM); 12-byte salt
  inside Argon2id encoded hash; session id random 32-byte URL-safe; request_key 32 random bytes hex;
  nonce header 16–64 lowercase hex.
- Note the separation of duties: no module outside `app/crypto.py` writes ciphertext columns; no
  module outside `app/audit.py` writes audit rows.

### Beat 7 — Secure vs vulnerable before/after demonstration story
- Choose **one detailed story** (recommended: **IDOR**, plus **replay** as the second if time allows)
  and one compact table for the rest.
- IDOR: `demo/01_idor.py` runs `public_user` requesting `/items/4` (Secret, other department).
  `SECURE_MODE=0`: `check_access` returns allow → HTTP 200 with content. `SECURE_MODE=1`: no read-up
  and need-to-know deny → 403, `VIEW_DENIED` audit row with reason. Mention the dashboard still
  hides the item in mode 0 because it calls `check_access(..., ignore_mode=True)` — "UI-only
  protection" is the weakness; the direct URL is the proof.
- Replay: `demo/07_replay.py` captures a signed API request. Mode 0: `@require_signed` is a no-op,
  replay works. Mode 1: same nonce rejected 401 and logged `REPLAY_REJECTED`.
- Seven-demo table (one line each): 01 IDOR, 02 plaintext DB, 03 SQLi login, 04 brute force, 05 audit
  tamper, 06 Biba write-up, 07 replay. Each script runs a fresh temp DB, real app/seed, both modes,
  and prints matching audit rows.
- Mention **original contributions**: AES-256-GCM envelope encryption + AAD + transactional sealing
  (Ahsan), HMAC/nonce replay protection (Amina), key-evolving HMAC audit chain + checkpoints (Kundi).
- Evidence of testing: 284 tests passing (`pytest -q`) including real-route integration, hardening,
  UI and policy tests.

### Beat 8 — Honest limitations and member contributions
- State limitations (exact list in §4) and what production would need instead.
- Show the three-member ownership/contribution table (§5) and what each member can defend.

---

## 4. Limitations the presentation must include

- **Teaching prototype:** not a hardened multi-tenant production service.
- **Secrets in `.env`/environment:** `MASTER_KEY` and `AUDIT_SEED` are not in an HSM/KMS; server
  compromise exposes them.
- **Audit forward security caveat:** the ratchet protects past entries only if the attacker lacks
  `AUDIT_SEED`. In the classroom demo the seed stays in `.env` for recovery/verification; real
  forward security requires an offline auditor-held seed removed from the server after chain start.
- **Local state/checkpoint files:** `<db>.auditkey` and `<db>.checkpoint` sit next to the DB by
  default; production should place checkpoints on separate append-only/off-box storage
  (`AUDIT_CHECKPOINT_PATH`/`AUDIT_STATE_PATH` exist for overrides).
- **Single process:** rate limiting and locks are in-memory/thread-local; multi-worker deployment
  would need shared storage (e.g. Redis) and distributed locking, and only one writer should seal
  the audit chain.
- **Intentional vulnerability mode:** `SECURE_MODE=0` disables access checks, encryption (plaintext),
  parameterized SQL (SQLi), lockout/rate limiting, CSRF protection and uses MD5 — only for demos.
  Explicit blank `SECURE_MODE` warns and keeps legacy demo compatibility.
- **Login CSRF / cookies:** `/login` has no pre-session CSRF token and uses origin/Sec-Fetch-Site
  checks; `Secure` cookie requires HTTPS or `COOKIE_SECURE=1`; lockout responses reveal that a
  username exists (accepted usability trade-off).
- **Information leaks by design for demos:** missing items 404 vs denied items 403, duplicate
  username 409 — can enable enumeration.
- **Public-account limits:** creation is blocked in both modes and the UI hides create/edit/revoke
  controls, but direct edit/revoke are policy-checked only in secure mode; vulnerable mode
  intentionally bypasses them. Public accounts are directed to an administrator, and there is no
  automated on-behalf-of creation workflow.
- **UI:** accessible/responsive dark-first design with keyboard mobile drawer and persisted theme,
  but not formally WCAG-audited; demo screenshots remain manual.

---

## 5. Revised member contributions (use these attributions)

| Member | Responsibility | Files / deliverables | Can defend in Q&A |
|---|---|---|---|
| **Ahsan** | Backend request flow, access-control policy, encryption | `app/__init__.py`, `app/config.py` (shared), `app/access.py`, `app/vault.py`, `app/crypto.py` | Rule ordering (Bell-LaPadula + Biba + compartments/grants), admin caps, Public creation block and secure-mode edit/revoke denial, shared delivery path, AES-256-GCM envelope encryption, AAD binding, transactional sealing, `ItemChanged`/409, security headers, startup validation. |
| **Amina** | Authentication, security controls, testing and demos | `app/auth.py`, `app/security.py`, `demo/01..07`, `demo/_common.py`, `tests/`, `docs/stride.md`, `docs/demo_script.md` | Argon2id vs MD5 demo, opaque sessions/cookies, lockout concurrency, rate limiting, CSRF, HMAC replay protection, input validation, audit event bridge, 284-test suite and attack demos. |
| **Kundi** | Database, audit chain, UI | `app/db.py`, `app/audit.py`, `app/schema.sql`, `app/templates/*`, `app/static/*`, `demo/seed.py` | SQLite schema/helpers, atomic `consume_view`, key-evolving HMAC audit chain, ratchet state overwrite, checkpoints/truncation, `/audit` routes, responsive accessible dark-first UI, theme persistence and mobile drawer. |

Note: `app/config.py` holds shared constants; primary owner Ahsan for documentation purposes.

---

## 6. Diagram and visual suggestions

1. **CIA mapping diagram** — three columns (Confidentiality / Integrity / Availability) with controls
   and files, showing how each control contributes to the triad.
2. **Architecture/request-flow diagram** — parallel paths: browser HTML route vs signed API route,
   converging on policy → crypto → view consumption → audit.
3. **Access-control matrix** — clearance 0–3 vs integrity 0–2, showing no read-up/no write-up and
   department/grant gate.
4. **Envelope-encryption diagram** — content + AAD → AES-256-GCM(data key, nonce) → ciphertext+tag;
   data key + same AAD → AES-256-GCM(MASTER_KEY, wrap nonce) → wrapped key; note separate fresh
   nonces and where each column is stored.
5. **Audit-chain diagram** — rows with `prev_hash`/`tag`, key ratchet `K_0→K_1→…`, state file
   overwriting old key, checkpoint every 5 entries, verifier replay path.
6. **Replay-protection diagram** — signed request fields, server checks in order (headers → signature
   → timestamp → nonce insert), rejection audit.
7. **Before/after screenshot/console panels** — mode 0 vs mode 1 for IDOR (and replay), plus the
   seven-demo summary table.
8. **Limitations/production-hardening table** — what the prototype does vs what production needs.

Keep slide text minimal: one idea per visual, 5–7 short bullets maximum per slide, speaker notes carry
the detail. Do not create slide-by-slide filler; structure around the eight narrative beats.

---

## 7. Ready-to-paste prompt for a presentation-generation AI

```text
Create a university Information Security presentation for a three-person team project called HierVault.

Audience and focus: a university Information Security examiner. The teacher evaluates security
techniques, how the system protects confidentiality, integrity and availability (CIA), encryption
algorithms, hashing techniques, and honest reasoning about limitations. The presentation must be
accurate, evidence-based, and not slide-by-slide filler: use diagrams, short evidence tables and one
strong before/after attack story. Every claim must map to the exact files/functions below. Do NOT
invent features (no JWT/SSO/MFA/OAuth, no TLS terminator, no HSM/KMS, no Redis/multi-node, no audit
digital signatures beyond the stated HMAC chain).

System: HierVault, a Flask + SQLite teaching vault with Bell-LaPadula confidentiality, Biba integrity,
department compartments + explicit grants, roles user/admin/officer, and a switch SECURE_MODE=1
(secure default) vs SECURE_MODE=0 (intentionally vulnerable classroom mode). The app code is nine
Python files in app/: __init__.py, config.py, db.py, auth.py, security.py, access.py, vault.py,
crypto.py, audit.py, plus schema.sql, templates/ and static/.

Follow this eight-beat narrative flow:
1. Problem and threat model (outside attacker, low-clearance insider, stolen DB attacker, captured
   request attacker; STRIDE mappings; explain SECURE_MODE).
2. Architecture and canonical request flow (authenticate @login_required -> authorize check_access/
   check_create/check_revoke/admin checks -> decrypt/verify load_item_plaintext -> consume_view ->
   audit log_security_event/audit.log_event -> respond; shared delivery path serve_authorized_item).
3. Confidentiality controls: access rules in app/access.py:check_access (no read-up, department or
   grant, revoked/expired/view cap; Public cannot create, and secure mode denies edit/revoke);
   envelope encryption in app/crypto.py
   (AES-256-GCM, random 256-bit data key per item, separate fresh 96-bit nonces for content and key
   wrap, MASTER_KEY wraps data key, AAD = item_id:classification, tag failure raises DecryptionError);
   server-side opaque sessions (cookie id random, only SHA-256 stored, HttpOnly/SameSite=Lax/Secure
   with HTTPS or COOKIE_SECURE=1, 1h expiry, rotated on login); Argon2id passwords (per-password
   random salt, memory-hard, defaults time_cost 3 / memory 65536 KiB / parallelism 4); security
   headers and Cache-Control: no-store; generic error pages.
4. Integrity controls: Biba no write-up + Bell-LaPadula no write-down on edits; check_create equality
   rules; officer-only downward declassification; transactional sealing save_item; update/declassify
   with BEGIN IMMEDIATE writer lock + snapshot check (ItemChanged -> 409); atomic view consumption
   db.consume_view; tamper-evident audit chain Tag_i = HMAC-SHA256(K_i, entry_i || Tag_{i-1}),
   K_0 = SHA-256(AUDIT_SEED), K_{i+1} = SHA-256(K_i || "ratchet"), only current key in <db>.auditkey
   (0600, atomic replace), per-db checkpoints every 5 entries (<db>.checkpoint) and key-counter
   truncation checks; replay protection (@require_signed in app/security.py): X-Timestamp, X-Nonce
   (16-64 lowercase hex), X-Signature = HMAC-SHA256(session.request_key, METHOD \n PATH?QUERY \n
   timestamp \n nonce \n SHA-256_hex(body)), ±30s window, signature verified before atomic nonce
   primary-key insert, rejections logged REPLAY_REJECTED; CSRF token per session (hmac.compare_digest)
   with global guard + @csrf_protect, login origin/Sec-Fetch-Site check; input validation.
5. Availability / safe failure: 5 failures -> 300s account lockout with transactional counter and
   conditional success reset; per-IP sliding window 10 login POSTs/60s (remote_addr only, monotonic,
   bounded memory, 429 + Retry-After); decrypt before consuming a view so corrupt records don't spend
   budget; conditional UPDATE for atomic view cap; fast startup validation of SECURE_MODE/MASTER_KEY/
   AUDIT_SEED; session expiry fail-closed; generic 500/403 errors; 1MB request cap; nonce cleanup.
6. Cryptography and hashing choices: clearly distinguish encryption (AES-256-GCM, reversible, also
   authenticates tag+AAD), password hashing (Argon2id, salted memory-hard one-way), fast hashing
   (SHA-256 for session-id digest, seed derivation, key ratchet, body digest), keyed integrity
   (HMAC-SHA256 for audit tags and API signatures), and MD5 only as an intentional weak demo in
   SECURE_MODE=0. State key/nonce/tag sizes and parameter values above.
7. Secure vs vulnerable demonstration story: detail IDOR (demo/01_idor.py: public_user requests
   /items/4 Secret item in another department; mode 0 allowed HTTP 200; mode 1 denied 403 + VIEW_DENIED
   audit row; dashboard filtered in both modes via check_access(ignore_mode=True) demonstrating
   "UI-only protection"); also replay (demo/07_replay.py). Include a compact table of all seven demos:
   01 IDOR, 02 plaintext DB, 03 SQLi login, 04 brute force, 05 audit tamper, 06 Biba write-up,
   07 replay. Mention the three original contributions: AES-256-GCM envelope encryption with AAD and
   transactional sealing (Ahsan), replay protection (Amina), key-evolving HMAC audit chain with
   checkpoints (Kundi). Mention pytest suite: 284 passed.
8. Honest limitations and member contributions: state all limitations exactly (prototype; secrets in
   env not HSM/KMS; AUDIT_SEED in .env for classroom means forward security requires offline auditor
   seed removed from server; state/checkpoint files beside DB unless paths overridden; single-process
   in-memory limiter/locks not distributed; SECURE_MODE=0 intentionally insecure; blank SECURE_MODE
   legacy warning; login has no pre-session CSRF token; Secure cookie needs HTTPS/COOKIE_SECURE=1;
   lockout reveals username existence; 404 vs 403 and 409 enumeration; no on-behalf-of creation for
   Public accounts; UI not formally WCAG audited; manual screenshots). Attribution table: Ahsan =
   backend request flow, access control, encryption (app/__init__.py, app/config.py shared,
   app/access.py, app/vault.py, app/crypto.py); Amina = authentication, security controls, tests and
   demos (app/auth.py, app/security.py, demo/01..07, tests/); Kundi = database, audit chain, UI
   (app/db.py, app/audit.py, app/schema.sql, app/templates/*, app/static/*, demo/seed.py).

Suggested visuals: CIA mapping; architecture/request flow; clearance/integrity policy matrix;
envelope encryption diagram; audit-chain + ratchet/checkpoint diagram; replay-check ordering
diagram; before/after console panels; limitations table. Use short bullets (max 5-7 per slide) and
put detail in speaker notes. Include exact file/function references alongside claims. Keep tone
academic, precise, and honest about trade-offs.
```

---

## 8. Quick fact sheet (for slide footers / Q&A)

- **Default mode:** `SECURE_MODE` unset/blank? Unset defaults to secure `1`; explicit blank warns and
  selects vulnerable demo for historical compatibility; invalid strings raise startup error.
- **Supported secure values:** `1`, `true`, `yes`, `on`; **vulnerable values:** `0`, `false`, `no`, `off`.
- **Access actions:** `view`, `edit`, `download`, `declassify` (`app/access.py:ACTIONS`).
- **Levels:** Clearance/classification `PUBLIC=0, INTERNAL=1, CONFIDENTIAL=2, SECRET=3`; integrity
  `LOW=0, MEDIUM=1, HIGH=2`; roles `user`, `admin`, `officer`.
- **Crypto sizes:** AES-256 data key (32 bytes), `MASTER_KEY` 32 bytes Base64, GCM nonce 12 bytes
  freshly random per content/wrap operation, GCM tag 16 bytes (managed by `cryptography` AESGCM).
- **Argon2id defaults:** `time_cost=3`, `memory_cost=65536 KiB` (64 MiB), `parallelism=4`; hashes
  encode a fresh random salt and parameters; tests can lower cost via env.
- **Session:** cookie `hv_session`, random URL-safe 32-byte id, stored SHA-256, TTL 3600 s, per-session
  `request_key` (32 random bytes hex) and `csrf_token`.
- **Lockout/limit:** 5 failed attempts → 300 s lock; 10 login POSTs per 60 s per IP; replay window ±30 s;
  nonce length 16–64 lowercase hex; signature 64 hex chars; request body cap 1 MB.
- **Audit:** checkpoint every 5 sealed entries; `/audit/` and `/audit/verify` restricted to
  `admin`/`officer`; `/audit/checkpoint` returns newest checkpoint text attachment; recent view limit
  200.
- **Tests/demos:** `pytest -q` → 284 passed (1 expected warning for blank `SECURE_MODE` in a legacy
  compatibility test); `python demo/01_idor.py` … `07_replay.py` run both modes on fresh temp DBs and
  print audit rows. Demo password for all seeded accounts: `Demo@12345` (shown on login page only in
  vulnerable mode).
