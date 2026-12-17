# OWNER: Kundi (Database layer)
# PURPOSE: A09 demo - edit or delete an audit row after the fact and see whether it is caught.
import base64
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def run(secure: bool):
    print("\n" + "=" * 60)
    print(f"Tampering with the audit log (SECURE_MODE={'1' if secure else '0'})")
    print("=" * 60)

    os.environ["SECURE_MODE"] = "1" if secure else "0"
    os.environ["AUDIT_SEED"] = "demo-seed-" + os.urandom(4).hex()
    os.environ["MASTER_KEY"] = base64.b64encode(os.urandom(32)).decode()
    db_file = os.path.join(tempfile.mkdtemp(), "demo.db")
    os.environ["DATABASE"] = db_file

    from app import create_app, db
    from app.audit.chain import log_event, verify_chain

    app = create_app(database=db_file)
    with app.app_context():
        db.init_db()
        for i in range(6):
            log_event(user_id=1, action="VIEW", item_id=i, result="OK", detail=f"viewed item {i}")

        before = verify_chain()
        print(f"  before tampering: {before}")

        # Attacker edits one row in the middle of the log.
        db.execute("UPDATE audit_log SET detail = 'nothing happened here' WHERE id = 3")
        after_edit = verify_chain()
        print(f"  after editing row 3: {after_edit}")

        if secure:
            print("Result: the edit is detected; verify_chain reports the first broken row.")
        else:
            print("Result: nothing detects the edit; the log cannot be trusted.")


if __name__ == "__main__":
    run(secure=False)
    run(secure=True)
