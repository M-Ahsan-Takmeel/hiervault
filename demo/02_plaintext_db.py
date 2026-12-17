# OWNER: Kundi (Database layer)
# PURPOSE: A02 demo - read a "secret" item's content straight out of the database file,
# without going through the app, any login, or any access check at all.
#   SECURE_MODE=0: the item's content is sitting in the DB file as plain, readable bytes.
#   SECURE_MODE=1: the same file holds AES-256-GCM ciphertext, unreadable without MASTER_KEY.
import os
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def run(secure: bool):
    print("\n" + "=" * 60)
    print(f"Reading the DB file directly (SECURE_MODE={'1' if secure else '0'})")
    print("=" * 60)

    os.environ["SECURE_MODE"] = "1" if secure else "0"
    os.environ.setdefault("AUDIT_SEED", "demo-seed")
    import base64
    os.environ["MASTER_KEY"] = base64.b64encode(os.urandom(32)).decode()
    db_file = os.path.join(tempfile.mkdtemp(), "demo.db")
    os.environ["DATABASE"] = db_file

    from app import create_app, db
    app = create_app(database=db_file)
    with app.app_context():
        db.init_db()
        from app.vault.service import save_item
        save_item({"title": "Master API key", "type": "secret", "department_id": 1,
                  "classification": 3, "integrity": 2, "owner_id": 1}, b"sk-live-TOP-SECRET-9f8e7d6c")

    # Now pretend to be an attacker who only has the raw .db file, no app, no login.
    raw = sqlite3.connect(db_file)
    row = raw.execute("SELECT ciphertext FROM items WHERE title = 'Master API key'").fetchone()
    content = row[0]
    print(f"  raw bytes from the items table: {content!r}")
    if secure:
        found = b"sk-live" in content
        print(f"  secret string visible in the raw bytes: {found}")
        print("Result: the stored bytes are ciphertext; the secret cannot be read without MASTER_KEY.")
    else:
        print(f"  secret string visible in the raw bytes: {b'sk-live' in content}")
        print("Result: the secret is sitting in the database file in the clear.")


if __name__ == "__main__":
    run(secure=False)
    run(secure=True)
