# Full-project review: what was wrong and what changed

The original 128 tests all passed, but most of them ran against stand-ins (`tests/harness.py`,
`tests/support_db.py`), so nothing had ever exercised the three layers together. Every item below was
reproduced on the real app first, then fixed, and now has a regression test in `tests/test_integration.py`
(32 of those tests fail on the original code).

Files owned by someone else were edited (the review asked for corrections). Owners: please read your section.

## Kundi (database layer)
| # | Problem | Fix |
|---|---|---|
| 1 | **Audit chain was not forward-secure** (the original contribution). Every `K_i` was re-derived from `AUDIT_SEED` on each call and nothing was deleted, so anyone with the seed could forge the whole history. | `app/audit.py`: the server keeps only the current key in `<db>.auditkey` and overwrites it after each entry. Verification replays from the auditor's seed (`verify_chain(seed=...)`). See `docs/stride.md` for the honest limit (seed in `.env` in the demo). |
| 2 | Concurrent requests (Flask runs threaded) sealed two entries with the same key index, so the log reported tampering when none happened. | Writer lock in `log_event`. |
| 3 | The checkpoint file was a single shared `audit_checkpoint.txt` in the working directory: a fresh database was flagged as truncated by another database's checkpoint. | Checkpoint and key state are per database (`<db>.checkpoint`, `<db>.auditkey`). |
| 4 | Wiping the **entire** audit table passed verification (`if checkpoint and rows`). A malformed checkpoint line crashed verification. | Checkpoint check runs on an empty table; the key counter also detects truncation; bad lines are skipped. |
| 5 | **Declassifying an item made it permanently unreadable**: `classification` is in the AES-GCM AAD but only the column was updated. | New `crypto.declassify_item` re-seals the content; the declassify route uses it. |
| 6 | `schema.sql` could not be run twice. | `CREATE TABLE IF NOT EXISTS`. |

## Ahsan (backend layer)
| # | Problem | Fix |
|---|---|---|
| 7 | `python run.py` on a fresh checkout crashed (no tables). | `create_app` creates the tables if missing. |
| 8 | **`GET /api/items/<id>` never consumed a view**: `view_cap` was bypassable through the API. | It calls `db.consume_view` like the HTML route. |
| 9 | **A JSON edit silently overwrote the item with empty content** (the route only read `request.form`). | Edit accepts JSON and forms. |
| 10 | An admin could change **their own department** (and anyone's, with no validation), contradicting "users cannot change their own clearance/department". | Self-change denied and logged; admins cannot touch accounts above their own clearance; targets/departments must exist. |
| 11 | Admin could create users with any role string, negative or text values (HTTP 500), a username or password the login form then refuses, or an `officer` (who can declassify). | Validation of role, ranges, username/password format (min 8), duplicate (409); integrity capped like clearance; officers are provisioned by the seed only. |
| 12 | A denied create was logged as `CREATE_DENIED`, which is not in the frozen action list. | Logged as `CREATE` with result `DENIED`. |
| 13 | `user` was only passed to the dashboard, so the admin, item and audit pages had no header, logout or admin link. | Context processor in `create_app`. |
| 14 | No UI for creating items or changing clearance/department (routes existed). | Forms added (dashboard, admin). |

## Amina (security layer)
| # | Problem | Fix |
|---|---|---|
| 15 | **Demos 03, 04 and 07 ran against a fake harness**, so "done" had never been shown on the real routes. 03/04/07 also crashed when run as `python demo/03_sqli.py`. | `demo/_common.py` builds the real app and seed; all seven scripts run standalone. |
| 16 | Demos 01 and 06 *claimed* the attack was logged without checking. | Every demo prints the matching audit-log rows. |
| 17 | `X-Timestamp: ²` passed `isdigit()` but crashed `int()` (HTTP 500). | ASCII digits only, length-limited. |

## Shared
- `SECURE_MODE=true` (or `on`/`yes`) silently ran the app in **vulnerable** mode; only the exact string `1` counted. Now parsed properly.
- Secure mode started without `MASTER_KEY`/`AUDIT_SEED` and then failed on the first request; now fails at start-up with the generation command.
- `run.py` used `debug=True` (the Werkzeug debugger allows remote code execution); now off unless `FLASK_DEBUG=1` in vulnerable mode.
- `ROLES` was missing from `app/config.py` although `docs/interfaces.md` lists it. Request bodies capped at 1 MB.
- Stale status docs (`amina_done.md` said the other layers did not exist) updated; `.gitignore` covers the new sidecar files.

## Not changed: decisions for the team / later follow-ups
1. **Create vs write-down.** Edit forbids write-down, but `POST /items/new` lets a SECRET user create a *public* item and put secrets in it. Either forbid `classification < clearance` on create or accept it as a known limit. (Still a documented design choice.)
2. A missing item is 404 while a forbidden one is 403, so item ids can be enumerated. Return 403/404 uniformly if that matters.
3. ~~`view_item` spends a view before decrypting; if decryption fails the view is still used.~~ Fixed in follow-up #31: `serve_authorized_item` decrypts first and only then atomically claims a view.
4. ~~`save_item` inserts then updates in two commits; a crash between leaves an empty ciphertext row.~~ Fixed in follow-up #30: create and encryption share one transaction; encryption failure rolls back the row.
5. `/login` is still exempt from CSRF tokens (no pre-login session), but secure mode now rejects cross-site browser login POSTs via `Sec-Fetch-Site`/`Origin` (follow-up #29). `Secure` cookie needs HTTPS or `COOKIE_SECURE=1`.
6. `docs/interfaces.md` is frozen and untouched, but note that the replay signature includes the query string.
7. Screenshots for `docs/demo_script.md` still have to be taken by hand.

## Follow-up: UI and repository fixes (post-review)

| # | Problem | Fix |
|---|---|---|
| 18 | **Declassify button silently lowered every item to Public**: `dashboard.html` posted field `level`, the route read `classification` (default `0`), so the officer's selection was ignored. | The route accepts both `classification` and `level` and rejects a missing level with 400 instead of defaulting to 0; the dashboard form now sends `classification`. Regression tests added for both. |
| 19 | **The Admin link in the top bar was `/admin/` while the route is `/admin` → clicking it gave a 404.** | Nav link fixed and `/admin/` added as an alias. |
| 20 | **Denied HTML pages leaked the rule details** ("no read-up: clearance 0 < classification 3") to the user, contradicting `app/access.py` and STRIDE. | HTML denials now render the error page with a generic "Access denied"; the detailed reason stays in the audit log and the JSON API used by the demos. |
| 21 | `error.html` existed but was never wired up: 403 showed plain text and 404 showed Flask's default page. | Registered HTTPException + Exception handlers returning `error.html` for HTML and JSON for API requests. |
| 22 | **Dashboard list was not filtered in SECURE_MODE=0**, contradicting the "UI-only protection" demo story (`check_access` returned allow immediately). | `check_access(..., ignore_mode=True)` applies the real rules for the dashboard/buttons in both modes; a direct URL still bypasses in vulnerable mode (IDOR demo unchanged). |
| 23 | `login.html` was a separate page with inline CSS, no dark mode, no `SECURE_MODE` banner and no hint of the demo accounts. | Rewritten on the shared `style.css` with dark mode, the vulnerability banner, an accessible error alert and a demo-account hint. |
| 24 | Wide tables (dashboard, admin, audit, search) overflowed on narrow screens; inline forms were cramped; Revoke had no confirmation; item page had no Edit link; no active-nav state; admin had a create-department route but no form. | `.table-wrap` horizontal scroll, active nav highlighting, revoke confirmation, Edit/Revoke actions on the item page, department form in the admin console, dark-mode badge colours, focus outlines. |
| 25 | The test suite took **7m24s** because every seeded/login test paid the production Argon2 cost. | Argon2 cost is overridable through `ARGON2_TIME_COST`/`ARGON2_MEMORY_COST`/`ARGON2_PARALLELISM`; `tests/conftest.py` lowers them for tests only. Full suite is now **260 passed in ~35s**. |
| 26 | The UI was functional but plain; no dark-first look, no sidebar shell or overview of vault state. | Dark-first SaaS-style redesign in `style.css`/`base.html` with a persisted light toggle (`app.js`, `localStorage`), role-gated sidebar, stat tiles and recent activity on the dashboard (read-only queries only), restyled item/admin/audit/search/error/login pages. All security logic and existing routes/forms unchanged. |
| 27 | The public account (`public_user`, Public clearance) could create and store new documents like any other user. | Public-level accounts can no longer create items: `access.can_create_items` blocks creation in both modes (audit `CREATE` / `DENIED`), the sidebar and dashboard hide "New item", the dashboard explains to ask an administrator, and `GET /items/new` returns a helpful 403. Secure mode also denies direct edit/revoke (`check_access("edit")`, `check_revoke`), and the UI hides those buttons in both modes; `SECURE_MODE=0` still intentionally bypasses direct edit/revoke policy. Tests added. |

## Hardening, accessibility and regression pass (final review)

| # | Problem | Fix |
|---|---|---|
| 28 | Default/typo configuration could silently run the vulnerable demo; missing `SECRET_KEY` used a known fallback; secrets failed only on first request. | `app/security.py:configured_mode` defaults to `1`, rejects invalid values, and keeps explicit blank as the legacy vulnerable opt-out with a warning; `create_app` fails fast on bad/missing `MASTER_KEY`/`AUDIT_SEED`; missing `SECRET_KEY` uses a random per-process key; extra CSP-equivalent/security headers and forced `Cache-Control: no-store`. |
| 29 | Concurrent lockout/reset could clear a lock; cross-site login POSTs and open redirects in `next`; malformed session expiry could stay valid. | Transactional failure counting and conditional success update in `app/auth.py`; `Sec-Fetch-Site`/`Origin` login check; `safe_next_url` rejects protocol-relative/backslash/control paths; `auth.load_session` deletes malformed/expired sessions and fails closed; `body_fields` rejects lone surrogates; IDs above SQLite's 64-bit range return 404. |
| 30 | Encryption insert/update were not atomic; edits and declassification could race on stale permissions; failed decryption could cost a view; downloads were cacheable and bypassed the view budget. | `crypto.save_item` seals in one transaction; `_lock_item_row` uses `BEGIN IMMEDIATE` + snapshot check (`ItemChanged` → 409); `serve_authorized_item` decrypts before atomically consuming a view and serves HTML/API/download alike; `after_request` overrides `send_file`'s cache header with `no-store`. |
| 31 | Dashboard/activity could reveal titles or links the user cannot access; audit screen leaked denial details; no-checkpoint response was unhelpful. | Dashboard activity filtered to currently authorized items and unauthorized audit links/details removed; HTML error pages generic; `/audit/checkpoint` explains when no checkpoint exists yet; audit seed belongs to each app instance and verification holds the chain lock. |
| 32 | Public form/input edge cases and admin UI offered actions that secure policy will reject. | Shared `whole_number`/`body_fields` validation; admin template hides self/higher-clearance edit controls and labels password rules in secure mode; `error.html` alerts are accessible and offer a back-to-admin link; seed hashes each account separately with its own Argon2 salt. |
| 33 | Some security modules lacked explanatory comments for students, and test count/docs were stale. | Plain-English comments added across auth, authorization, crypto, replay, CSRF, database, and audit modules; `tests/test_hardening.py` added (19 hardening tests); `VIVA.md` written with architecture, code map, member scripts and 15 Q&A; README/demo/review docs refreshed. Full suite: **284 passed**. |
