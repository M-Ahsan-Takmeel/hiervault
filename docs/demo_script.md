# OWNER: Amina (Security + Testing layer)
# Demo script

Run each pair with `python demo/0X_name.py` from the project root (no PYTHONPATH needed). Every script
runs the attack first with `SECURE_MODE=0` (showing it succeed), then with `SECURE_MODE=1`
(showing it blocked and logged), against a fresh temporary database each time, on the real app and the real seed. After each attack the script
prints the matching rows of the audit log, which is the "blocked and logged" evidence to screenshot.

| # | Script | Attack | OWASP / threat |
|---|---|---|---|
| 01 | `01_idor.py` | Change the item id in the URL to read a secret item in another department | A01, Information disclosure |
| 02 | `02_plaintext_db.py` | Read a secret's content straight from the `.db` file, no login at all | A02, Information disclosure |
| 03 | `03_sqli.py` | SQL-injection payloads in the login username field | A03, Spoofing |
| 04 | `04_bruteforce.py` | Unlimited password guesses against one account | A07, Denial of service |
| 05 | `05_audit_tamper.py` | Edit a row in the audit log after the fact | A09, Repudiation |
| 06 | `06_biba_write_up.py` | A low-integrity user edits a high-integrity item | Elevation of privilege (Biba) |
| 07 | `07_replay.py` | Capture one signed API request and resend it | Tampering / Spoofing (original contribution) |

## For the live demo / screenshots
1. Use a separate database per mode — never switch `SECURE_MODE` on an existing database file.
   Seed the vulnerable database first:
   ```bash
   SECURE_MODE=0 DATABASE=hiervault_vuln.db python demo/seed.py
   ```
2. Start the vulnerable app with `SECURE_MODE=0 DATABASE=hiervault_vuln.db python run.py` and run
   through the dashboard, an item view, and the admin console, pointing out what is NOT being checked.
3. Stop it, seed a separate secure database with `SECURE_MODE=1 DATABASE=hiervault_secure.db python
   demo/seed.py`, then start it with `SECURE_MODE=1 DATABASE=hiervault_secure.db python run.py`.
   Repeat the same clicks, showing the actions now denied and `/audit/verify` reporting the log as intact.
4. Run all 7 demo scripts back to back, screenshotting the "before" (SECURE_MODE=0) and "after"
   (SECURE_MODE=1) console output for each.
5. Finish on `02_plaintext_db.py`, `05_audit_tamper.py` and `07_replay.py` specifically, since
   these cover the three original contributions (AES-256-GCM envelope encryption with AAD, the
   key-evolving HMAC audit chain, and HMAC + nonce replay protection) rather than standard checklist
   items.

## Test suite
`pytest` (284 tests) runs all automated tests (configuration/hardening, passwords, sessions, lockout, rate
limiting, CSRF, replay protection, SQL injection, encryption, the audit chain, the UI, and every access
policy rule).
