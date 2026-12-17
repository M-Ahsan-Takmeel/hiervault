# OWNER: Amina (Security + Testing layer)
# PURPOSE: Biba "no write-up" demo. A user with MEDIUM integrity tries to edit an item that requires
# HIGH integrity (an official record), which would let lower-trust input corrupt a high-trust record.
#   SECURE_MODE=0: check_access always allows, so the edit succeeds.
#   SECURE_MODE=1: the Biba rule in app/access/policy.py blocks it and the denial is logged.
# Run:  python demo/06_biba_write_up.py
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo._common import PASSWORD, banner, make_app, print_audit  # noqa: E402

DECLASSIFICATION_LOG = 5   # department Administration, classification 1, integrity 2 (HIGH)


def run(secure: bool):
    banner(f"Biba write-up: integrity-1 user edits an integrity-2 item  (SECURE_MODE={'1' if secure else '0'})")
    app = make_app(secure)
    # internal_user (Finance, clearance 1, integrity 1) gets a grant, so ONLY the Biba rule is being
    # tested, not need-to-know.
    from app import db
    with app.app_context():
        db.grant_access(user_id=2, item_id=DECLASSIFICATION_LOG, granted_by=1)

    client = app.test_client()
    login = client.post("/login", json={"username": "internal_user", "password": PASSWORD}).get_json()
    r = client.post(f"/items/{DECLASSIFICATION_LOG}/edit",
                    data={"content": "tampered by a lower-integrity user", "csrf_token": login["csrf_token"]},
                    headers={"Accept": "application/json"})
    print(f"  POST /items/{DECLASSIFICATION_LOG}/edit as internal_user (integrity 1, item needs 2) -> HTTP {r.status_code}")
    print(f"  server said: {r.get_data(as_text=True).strip()[:110]}")
    seen = client.get(f"/items/{DECLASSIFICATION_LOG}", headers={"Accept": "application/json"})
    print(f"  item content afterwards: {seen.get_json().get('content') if seen.status_code == 200 else seen.status_code!r}")
    if secure:
        print("Result: blocked by Biba no-write-up:")
    else:
        print("Result: the high-integrity record is overwritten by a lower-integrity user:")
    print_audit(["EDIT_DENIED", "EDIT"])


if __name__ == "__main__":
    run(secure=False)
    run(secure=True)
