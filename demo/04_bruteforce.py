# OWNER: Amina (Security + Testing layer)
# PURPOSE: brute-force / lockout demo (A07), against the real /login route. Run:  python demo/04_bruteforce.py
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402

from demo._common import PASSWORD, banner, print_audit, start  # noqa: E402

TARGET_USER = "public_user"
GUESSES = ["123456", "password", "qwerty", "letmein", "admin123", "iloveyou", "monkey123"]


def run(secure: bool):
    server, base_url = start(secure)
    try:
        banner(f"Brute force against '{TARGET_USER}'  (SECURE_MODE={'1' if secure else '0'})")
        for guess in GUESSES:
            r = requests.post(f"{base_url}/login", json={"username": TARGET_USER, "password": guess})
            print(f"  tried {guess!r:16} -> {r.status_code}  {r.json().get('error', 'logged in')}")
        # one more try with the REAL password
        r = requests.post(f"{base_url}/login", json={"username": TARGET_USER, "password": PASSWORD})
        print(f"  tried correct password -> {r.status_code}  {r.json().get('error', 'logged in')}")
        if secure:
            print("Result: account locked after 5 failures, the real password is rejected too:")
            print_audit(["ACCOUNT_LOCKED", "LOGIN_FAIL"], limit=4)
        else:
            print("Result: no lockout, guessing can continue forever; the real password works:")
            print_audit(["ACCOUNT_LOCKED", "LOGIN_FAIL"], limit=4)
    finally:
        server.shutdown()


if __name__ == "__main__":
    run(secure=False)
    run(secure=True)
