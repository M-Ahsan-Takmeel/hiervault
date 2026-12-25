# OWNER: Kundi (Database, audit log & UI)
# PURPOSE: low-level DB access, shared across the whole app. Everyone imports "from app import db"
# and calls db.whatever(...), so these names must never change without updating docs/interfaces.md.
# The table definitions are in app/schema.sql.
import os
import sqlite3
import threading
import time

from flask import current_app, g

_LOCAL = threading.local()  # fallback connection when used outside a Flask app context (tests, demos)


def _row_to_dict(row):
    return dict(row) if row is not None else None


def get_db():
    """One sqlite3 connection per request (per app context), row_factory gives dict-like rows."""
    if current_app:
        if "db" not in g:
            path = current_app.config.get("DATABASE", "hiervault.db")
            g.db = sqlite3.connect(path, detect_types=sqlite3.PARSE_DECLTYPES)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db
    # No app context (a standalone script): keep one connection per thread.
    if not hasattr(_LOCAL, "conn"):
        path = os.getenv("DATABASE", "hiervault.db")
        _LOCAL.conn = sqlite3.connect(path, detect_types=sqlite3.PARSE_DECLTYPES)
        _LOCAL.conn.row_factory = sqlite3.Row
        _LOCAL.conn.execute("PRAGMA foreign_keys = ON")
    return _LOCAL.conn


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_app(flask_app):
    flask_app.teardown_appcontext(close_db)


def _default_schema_path() -> str:
    # Resolved relative to this file, not the process's current working directory, so init_db()
    # works the same whether it's called from run.py, a test with a different cwd, or a demo script.
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")


def init_db(schema_path=None):
    conn = get_db()
    with open(schema_path or _default_schema_path(), "r", encoding="utf-8") as f:
        conn.executescript(f.read())
    conn.commit()


# ---------------------------------------------------------------- generic helpers
def execute(sql, params=()):
    """Run INSERT/UPDATE/DELETE (or any string someone builds, for the SQLi demo). Returns lastrowid."""
    conn = get_db()
    # Commit on success and roll back on exceptions. In particular a duplicate
    # nonce must release the write lock before the rejection is audited.
    with conn:
        return conn.execute(sql, params).lastrowid


def query_one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def query_all(sql, params=()):
    return get_db().execute(sql, params).fetchall()


# ---------------------------------------------------------------- users
_USER_SAFE_FIELDS = "id, username, department_id, clearance, integrity, role"


def get_user(user_id):
    """Full row (includes password_hash, failed_attempts, locked_until) or None."""
    return _row_to_dict(query_one("SELECT * FROM users WHERE id = ?", (user_id,)))


def get_user_by_username(name):
    return _row_to_dict(query_one("SELECT * FROM users WHERE username = ?", (name,)))


def get_user_public(user_id):
    """Safe subset only: {id, username, department_id, clearance, integrity, role}. No password_hash."""
    return _row_to_dict(query_one(f"SELECT {_USER_SAFE_FIELDS} FROM users WHERE id = ?", (user_id,)))


def list_users():
    return [_row_to_dict(r) for r in query_all(f"SELECT {_USER_SAFE_FIELDS} FROM users ORDER BY id")]


def create_user(username, password_hash, department_id, clearance, integrity, role="user"):
    return execute(
        "INSERT INTO users(username, password_hash, department_id, clearance, integrity, role,"
        " failed_attempts, locked_until, created_at) VALUES (?,?,?,?,?,?,0,0,?)",
        (username, password_hash, department_id, clearance, integrity, role, int(time.time())),
    )


def set_user_clearance(user_id, clearance):
    execute("UPDATE users SET clearance = ? WHERE id = ?", (clearance, user_id))


def set_user_department(user_id, department_id):
    execute("UPDATE users SET department_id = ? WHERE id = ?", (department_id, user_id))


# ---------------------------------------------------------------- departments
def list_departments():
    return [_row_to_dict(r) for r in query_all("SELECT * FROM departments ORDER BY id")]


def create_department(name):
    return execute("INSERT INTO departments(name) VALUES (?)", (name,))


# ---------------------------------------------------------------- items
_ITEM_META_FIELDS = ("id", "title", "type", "department_id", "classification", "integrity",
                     "owner_id", "expires_at", "view_cap", "views", "revoked")


def _item_meta(row):
    if row is None:
        return None
    row = dict(row)
    return {key: row[key] for key in _ITEM_META_FIELDS}


def get_item(item_id):
    """Metadata only (docs/interfaces.md): never includes ciphertext/nonce/wrapped_key."""
    return _item_meta(query_one("SELECT * FROM items WHERE id = ?", (item_id,)))


def get_item_row(item_id):
    """Full row including ciphertext columns. For app.crypto only - nobody else should need it."""
    return _row_to_dict(query_one("SELECT * FROM items WHERE id = ?", (item_id,)))


def list_items():
    return [_item_meta(r) for r in query_all("SELECT * FROM items WHERE revoked = 0 ORDER BY id")]


def search_items_safe(term):
    """Parameterized search, used when SECURE_MODE=1."""
    like = f"%{term}%"
    return [_item_meta(r) for r in query_all(
        "SELECT * FROM items WHERE revoked = 0 AND title LIKE ? ORDER BY id", (like,))]


def search_items_vulnerable(term):
    """INTENTIONALLY VULNERABLE (A03): string-built SQL for the second injection demo. Used when SECURE_MODE=0."""
    sql = f"SELECT * FROM items WHERE revoked = 0 AND title LIKE '%{term}%' ORDER BY id"
    return [_item_meta(r) for r in query_all(sql)]


def consume_view(item_id):
    """Atomically uses up one view if a cap applies. Returns True if the view is allowed to proceed."""
    conn = get_db()
    # The policy check was a snapshot. Two requests can both see one view
    # left, but SQLite serializes these writes and only one can claim it.
    with conn:
        cur = conn.execute(
            "UPDATE items SET views = views + 1 WHERE id = ? AND revoked = 0"
            " AND (expires_at IS NULL OR expires_at >= ?) AND (view_cap IS NULL OR views < view_cap)",
            (item_id, time.time()),
        )
        return cur.rowcount == 1


def revoke_item(item_id):
    execute("UPDATE items SET revoked = 1 WHERE id = ?", (item_id,))


def set_item_classification(item_id, new_classification):
    """Column-only change. Do NOT call this directly for encrypted items: use
    app.crypto.declassify_item, which also re-seals the ciphertext (classification is in the AAD)."""
    execute("UPDATE items SET classification = ? WHERE id = ?", (new_classification, item_id))


def grant_access(user_id, item_id, granted_by):
    execute("INSERT INTO grants(user_id, item_id, granted_by) VALUES (?,?,?)", (user_id, item_id, granted_by))


def has_grant(user_id, item_id):
    row = query_one("SELECT 1 FROM grants WHERE user_id = ? AND item_id = ?", (user_id, item_id))
    return row is not None
