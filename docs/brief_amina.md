# Brief: Amina, Authentication, security controls, testing & demos
You own login, sessions, request protection and every attack demonstration.

## Files
`app/auth.py`, `app/security.py`, `app/templates/login.html` (UI owned by Kundi; security copy reviewed by Amina), `demo/01..07`, all `tests/` (including `tests/test_auth_replay.py`), `docs/stride.md`, `docs/demo_script.md`

## Tasks
1. **Passwords (A07):** `hash_password` / `verify_password`. Argon2 when `SECURE_MODE`, plain unsalted MD5 when not.
2. **Login, sessions (A07):** `/login`, `/logout`. Create a row in `sessions` with random `id`, `request_key`, `csrf_token`, expiry. Cookie flags: HttpOnly, SameSite, Secure where possible. Provide `current_user()`, `@login_required`, `@role_required`. **Do this first, Ahsan needs it.**
3. **Lockout and rate limiting:** after 5 failed logins lock the account for a time (`locked_until`), log `LOGIN_FAIL` and `ACCOUNT_LOCKED`. Rate limiting per IP in `SlidingWindowLimiter` in `app/auth.py`. Vulnerable mode: unlimited tries.
4. **Injection (A03):** login query is string-built when not `SECURE_MODE` (so `' OR '1'='1` bypasses it), parameterized plus input validation when secure.
5. **CSRF:** token check on HTML POST forms.
6. **Replay protection (original contribution):** `@require_signed` in `app/security.py`, using the header format in `docs/interfaces.md`. Check signature, 30 s window, nonce not in `nonces` table; store nonce; log `REPLAY_REJECTED`. No-op when not `SECURE_MODE`.
7. **Attack scripts `demo/01..07`:** idor, plaintext DB, sqli, brute force, audit tamper, Biba write-up, replay. Each script prints what it tried and whether it worked, so you can show before (`SECURE_MODE=0`) and after (`SECURE_MODE=1`).
8. **Documents:** STRIDE analysis and the demo script with screenshots, once things work.

## You are done when
All 7 attack scripts succeed in vulnerable mode and are blocked and logged in secure mode, and a captured API request replayed twice works in vulnerable mode and is rejected in secure mode.

## You depend on / who depends on you
Depends on: Kundi's `db.py` (users, sessions), Ahsan's routes (for the attack scripts). Ahsan depends on your `current_user()` and `login_required` early.
