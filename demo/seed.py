# OWNER: Kundi (Database layer)
# PURPOSE: populate a fresh database with departments, one user per clearance/role/integrity
# combination, and sample items at different classification levels. Run directly, or import seed().
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app, db
from app.auth import hash_password
from app.crypto import save_item

PASSWORD = "Demo@12345"

USERS = [
    # username,      dept,            clearance, integrity, role
    ("public_user",  "Finance",       0, 0, "user"),
    ("internal_user","Finance",       1, 1, "user"),
    ("conf_user",    "Intelligence",  2, 1, "user"),
    ("secret_user",  "Intelligence",  3, 2, "user"),
    ("admin",        "Administration",1, 1, "admin"),
    ("officer",      "Intelligence",  3, 2, "officer"),
]

ITEMS = [
    # title,                 type,      dept,            classification, integrity, content
    ("Office hours notice",  "document","Finance",       0, 0, b"The office is open 9 to 5, Monday to Friday."),
    ("Internal memo",        "document","Finance",       1, 1, b"Q3 budget review starts next week."),
    ("Threat assessment",    "document","Intelligence",  2, 1, b"Preliminary assessment, confidential distribution only."),
    ("Master API key",       "secret",  "Intelligence",  3, 2, b"sk-live-EXAMPLE-DO-NOT-USE-0000000000"),
    ("Declassification log", "document","Administration",1, 2, b"Record of items declassified this quarter."),
]


def seed():
    dept_ids = {}
    for name in sorted({u[1] for u in USERS} | {i[2] for i in ITEMS}):
        dept_ids[name] = db.create_department(name)

    user_ids = {}
    for username, dept, clearance, integrity, role in USERS:
        # Even when classmates share a demo password, each account should
        # have its own random Argon2 salt and therefore a different hash.
        pw_hash = hash_password(PASSWORD)
        user_ids[username] = db.create_user(username, pw_hash, dept_ids[dept], clearance, integrity, role)

    owner = user_ids["admin"]
    for title, typ, dept, classification, integrity, content in ITEMS:
        save_item(
            {"title": title, "type": typ, "department_id": dept_ids[dept], "classification": classification,
             "integrity": integrity, "owner_id": owner},
            content,
        )
    print(f"Seeded {len(USERS)} users and {len(ITEMS)} items. Password for every user: {PASSWORD}")


if __name__ == "__main__":
    app = create_app()
    with app.app_context():
        db.init_db()
        seed()
