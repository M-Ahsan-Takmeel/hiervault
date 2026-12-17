# OWNER: Amina (Security + Testing layer)
# PURPOSE: ORIGINAL CONTRIBUTION demo - capture a signed API request and replay it, against the real
# /api/items/<id> route.
#   SECURE_MODE=0: replay works every time.
#   SECURE_MODE=1: only the first copy is accepted; replays are rejected and logged as REPLAY_REJECTED.
# Run:  python demo/07_replay.py
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402

from app.security.replay import sign_request  # noqa: E402
from demo._common import PASSWORD, banner, print_audit, start  # noqa: E402

ITEM_ID = 4   # "Master API key", classification SECRET (see demo/seed.py)


def capture_request(base_url, session):
    """What the legitimate user's app sends once (and what a network attacker records)."""
    login = session.post(f"{base_url}/login", json={"username": "secret_user", "password": PASSWORD})
    request_key = login.json()["request_key"]
    ts, nonce = int(time.time()), secrets.token_hex(8)
    path = f"/api/items/{ITEM_ID}"
    headers = {"X-Timestamp": str(ts), "X-Nonce": nonce,
               "X-Signature": sign_request(request_key, "GET", path, ts, nonce)}
    return path, headers


def replay(base_url, session, path, headers, times=3):
    return [session.get(base_url + path, headers=headers).status_code for _ in range(times)]


def run(secure: bool):
    server, base_url = start(secure)
    try:
        banner(f"Replay attack on /api/items/{ITEM_ID} (SECURE_MODE={'1' if secure else '0'})")
        with requests.Session() as attacker:
            path, headers = capture_request(base_url, attacker)
            print(f"  captured one signed request for {path}")
            for i, status in enumerate(replay(base_url, attacker, path, headers), start=1):
                print(f"  send #{i}: HTTP {status}")
        if secure:
            print("Result: only the first copy is accepted, every replay is rejected and logged:")
        else:
            print("Result: every replay succeeds, the captured request works forever:")
        print_audit(["REPLAY_REJECTED", "VIEW"])
    finally:
        server.shutdown()


if __name__ == "__main__":
    run(secure=False)
    run(secure=True)
