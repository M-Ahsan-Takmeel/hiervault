# Amina's part - status: implemented, tested end to end on the real app

Owner of **authentication, security controls, tests, and demos**.

## What is written and working (after the 9-file consolidation)
- `app/auth.py` - Argon2id hashes (secure) / unsalted MD5 (vulnerable), `verify_password`,
  `needs_rehash`, `dummy_verify`; server-side sessions storing only SHA-256 of the random session
  id; `current_user()`, `current_session()`, `@login_required`, `@role_required`; `/login`,
  `/logout`, lockout after 5 failures, string-built login SQL only in `SECURE_MODE=0`; sliding
  window `SlidingWindowLimiter` / `@rate_limit`; global `csrf_guard` hook.
- `app/security.py` - `configured_mode()` / `secure_mode()`, shared validation (`body_fields`,
  `whole_number`), request helpers (`now`, `client_ip`, `wants_json`), `log_security_event()`
  bridge to the audit log, CSRF (`csrf_token`, `check_csrf`, `csrf_protect`, `reject_csrf`), and
  replay protection (`sign_request`, `@require_signed`) (**original contribution**).
- `demo/01..07` - all seven attack scripts run against the real app and the real seed, printing the
  audit-log rows that prove the attack was recorded in secure mode or left undetected in vulnerable mode.
- `tests/` - all automated tests (including `tests/test_auth_replay.py`, `tests/test_injection_csrf.py`,
  `tests/test_hardening.py` and the real-route `tests/test_integration.py`).

## Done criteria from the brief
| Criterion | Where it is checked |
|---|---|
| All 7 attack scripts succeed in vulnerable mode, are blocked and logged in secure mode | `tests/test_integration.py::test_demo_script_runs_in_both_modes`, plus the IDOR / SQLi / lockout / replay tests next to it |
| A captured API request replayed twice works in vulnerable mode, rejected in secure mode | `test_replay_works_in_vulnerable_mode_rejected_in_secure_mode` |
| Passwords use Argon2id salts, legacy MD5 upgrades, unknown users do dummy work | `tests/test_hardening.py`, `tests/test_auth_replay.py` |
| Sessions/CSRF/replay fail closed and are logged | `tests/test_auth_replay.py`, `tests/test_injection_csrf.py` |

## Notes for the other two
- `@require_signed` signs `METHOD \n PATH?QUERY \n timestamp \n nonce \n SHA256(body)`: the query string is
  included, matching `docs/interfaces.md`. Clients must sign the exact URL.
- `X-Timestamp` must be ASCII digits (a header such as `²` is a clean 401, not a 500).
- The session cookie gets `Secure` when served over HTTPS or `COOKIE_SECURE=1`.

## Still to do by hand
- The screenshots for `docs/demo_script.md` (before / after output of each script) cannot be generated
  by the code; take them when you rehearse.

## Run it yourself
```
pip install -r requirements.txt
pytest                                  # 284 passed
python demo/01_idor.py                  # ... through demo/07_replay.py
```
