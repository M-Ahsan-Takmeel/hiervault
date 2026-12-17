# OWNER: Amina (Security + Testing layer)
# PURPOSE: A01 demo - IDOR (Insecure Direct Object Reference). A low-clearance user simply changes the
# item id in the URL and asks for a SECRET item that belongs to a different department.
#   SECURE_MODE=0: check_access always allows (app/access/policy.py), so it works.
#   SECURE_MODE=1: no-read-up and need-to-know both block it, and the denial is written to the audit log.
# Run:  python demo/01_idor.py
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo._common import PASSWORD, banner, make_app, print_audit  # noqa: E402

SECRET_ITEM = 4   # "Master API key", classification 3, Intelligence department (see demo/seed.py)


def run(secure: bool):
    banner(f"IDOR: public_user asks for item {SECRET_ITEM} directly  (SECURE_MODE={'1' if secure else '0'})")
    client = make_app(secure).test_client()
    client.post("/login", json={"username": "public_user", "password": PASSWORD})
    r = client.get(f"/items/{SECRET_ITEM}", headers={"Accept": "application/json"})
    print(f"  GET /items/{SECRET_ITEM} as public_user (clearance 0) -> HTTP {r.status_code}  {r.get_json()}")
    if secure:
        print("Result: blocked by no-read-up / need-to-know:")
        print_audit(["VIEW_DENIED", "VIEW"])
    else:
        print("Result: the secret item is returned with no check at all:")
        print_audit(["VIEW_DENIED", "VIEW"])


if __name__ == "__main__":
    run(secure=False)
    run(secure=True)
