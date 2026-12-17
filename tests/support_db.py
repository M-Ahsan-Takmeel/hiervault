# OWNER: Amina (Security + Testing layer)
# TEST SCAFFOLDING ONLY. A tiny stand-in for Kundi's app/db.py so the security layer can be tested
# on its own. The tests patch these functions in; the real app never imports this file.
import pathlib
import sqlite3
import time

SCHEMA = pathlib.Path(__file__).resolve().parent.parent / "app" / "schema.sql"
PATH = None
NAMES = ["get_db", "execute", "query_one", "query_all", "get_user", "get_user_by_username",
         "create_user", "get_item"]


def init(path):
    global PATH
    PATH = str(path)
    conn = sqlite3.connect(PATH)
    conn.executescript(SCHEMA.read_text())
    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def execute(sql, params=()):
    conn = get_db()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def query_one(sql, params=()):
    conn = get_db()
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def query_all(sql, params=()):
    conn = get_db()
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def get_user(user_id):
    return query_one("SELECT * FROM users WHERE id = ?", (user_id,))


def get_user_by_username(name):
    return query_one("SELECT * FROM users WHERE username = ?", (name,))


def create_user(username, password_hash, department_id, clearance, integrity, role):
    return execute(
        "INSERT INTO users(username, password_hash, department_id, clearance, integrity, role, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (username, password_hash, department_id, clearance, integrity, role, int(time.time())))


def get_item(item_id):
    return query_one("SELECT * FROM items WHERE id = ?", (item_id,))
