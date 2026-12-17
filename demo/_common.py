# OWNER: Amina (Security + Testing layer)
# Shared setup for the attack demos: builds the REAL app (real db.py, routes, crypto, audit chain)
# on a throw-away database seeded by demo/seed.py, in whichever mode the demo asks for.
# (Earlier versions ran 03/04/07 against a fake test harness; they now hit the real routes.)
import base64
import contextlib
import io
import logging
import os
import pathlib
import sqlite3
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))          # so every script also works as `python demo/0X_name.py`

PASSWORD = "Demo@12345"
DB_FILE = None                          # path of the database built by the latest make_app()


def make_app(secure: bool, seed: bool = True):
    """Fresh Flask app + database. Returns the app; DB_FILE holds the database path."""
    global DB_FILE
    DB_FILE = str(pathlib.Path(tempfile.mkdtemp()) / "demo.db")
    os.environ["SECURE_MODE"] = "1" if secure else "0"
    os.environ["MASTER_KEY"] = base64.b64encode(os.urandom(32)).decode()
    os.environ["AUDIT_SEED"] = "demo-seed-" + os.urandom(4).hex()
    os.environ["DATABASE"] = DB_FILE
    from app import create_app, db
    app = create_app(database=DB_FILE)
    if seed:
        with app.app_context():
            from demo.seed import seed as seed_db
            with contextlib.redirect_stdout(io.StringIO()):
                seed_db()
    return app


def start(secure: bool):
    """Real HTTP server on a loopback port. Returns (server, base_url)."""
    from werkzeug.serving import make_server
    logging.getLogger("werkzeug").setLevel(logging.ERROR)      # no per-request noise in the demo output
    app = make_app(secure)
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def print_audit(actions, limit=8, label="audit log"):
    """Shows what the app wrote to its audit log, read straight from the database file."""
    marks = ",".join("?" for _ in actions)
    conn = sqlite3.connect(DB_FILE)
    try:
        rows = conn.execute(
            f"SELECT id, action, user_id, item_id, result, detail FROM audit_log"
            f" WHERE action IN ({marks}) ORDER BY id DESC LIMIT ?", (*actions, limit)).fetchall()
    finally:
        conn.close()
    if not rows:
        print(f"  {label}: no {'/'.join(actions)} entries (nothing was recorded)")
        return 0
    print(f"  {label} ({len(rows)} most recent matching entries):")
    for rid, action, uid, item, result, detail in reversed(rows):
        print(f"    #{rid} {action:<16} user={uid} item={item} result={result}  {detail[:60]}")
    return len(rows)


def banner(title: str) -> None:
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)
