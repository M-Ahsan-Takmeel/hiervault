# Amina's part - status: implemented, tested end to end on the real app

## What is written and working
- `app/auth/passwords.py` - Argon2id (secure) / unsalted MD5 (vulnerable), with safe upgrade on login
- `app/auth/sessions.py` - server-side sessions; cookie holds a random id, the DB stores only its SHA-256
- `app/auth/decorators.py` - `current_user()`, `current_session()`, `@login_required`, `@role_required`
- `app/auth/ratelimit.py` - sliding-window rate limit on login (secure mode only)
- `app/auth/routes.py` - `/login`, `/logout`, lockout after 5 failures, SQL-injection branch, global CSRF guard
- `app/security/csrf.py`, `app/security/replay.py` (**original contribution**), `app/security/events.py`
- `app/templates/login.html`
- `demo/01..07` - all seven attack scripts. **They now all run against the real app and the real seed**
  (earlier, 03/04/07 ran against a fake test harness) and each prints the audit-log rows that prove
  the attack was recorded (secure mode) or left no denial (vulnerable mode).
- `tests/test_auth_replay.py`, `tests/test_injection_csrf.py` (stand-in based, fast, isolated) and
  `tests/test_integration.py` (real app, real routes: the "done" criteria and every regression below)

## Done criteria from the brief
| Criterion | Where it is checked |
|---|---|
| All 7 attack scripts succeed in vulnerable mode, are blocked and logged in secure mode | `tests/test_integration.py::test_demo_script_runs_in_both_modes`, plus the IDOR / SQLi / lockout / replay tests next to it |
| A captured API request replayed twice works in vulnerable mode, rejected in secure mode | `test_replay_works_in_vulnerable_mode_rejected_in_secure_mode` |

## Notes for the other two
- `@require_signed` signs `METHOD \n PATH?QUERY \n timestamp \n nonce \n SHA256(body)`: the query string is
  included (stricter than the PATH in `docs/interfaces.md`). Clients must sign the exact URL they request.
- `X-Timestamp` must be ASCII digits (a header such as `²` is now a clean 401, it used to be a 500).

## Still to do by hand
- The screenshots for `docs/demo_script.md` (before / after output of each script) cannot be generated
  by the code; take them when you rehearse.

## Run it yourself
```
pip install -r requirements.txt
pytest                                  # 260 passed
python demo/01_idor.py                  # ... through demo/07_replay.py
```
