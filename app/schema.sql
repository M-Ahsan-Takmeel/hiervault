-- OWNER: Kundi (Database, audit log & UI). FROZEN after Day 1: changes need all 3 members to agree.
CREATE TABLE IF NOT EXISTS departments(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
  department_id INTEGER, clearance INTEGER NOT NULL,   -- 0 PUBLIC .. 3 SECRET
  integrity INTEGER NOT NULL,                          -- 0 LOW .. 2 HIGH
  role TEXT NOT NULL DEFAULT 'user',                   -- 'user' | 'admin' | 'officer'
  failed_attempts INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0,  -- unix time
  created_at INTEGER);

CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
  request_key TEXT NOT NULL,        -- per-session HMAC key used for replay protection
  csrf_token TEXT NOT NULL, created_at INTEGER, expires_at INTEGER);

CREATE TABLE IF NOT EXISTS items(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, type TEXT NOT NULL,   -- 'secret' | 'document'
  department_id INTEGER NOT NULL, classification INTEGER NOT NULL, integrity INTEGER NOT NULL,
  owner_id INTEGER NOT NULL,
  ciphertext BLOB, nonce BLOB, wrapped_key BLOB, wrap_nonce BLOB,   -- written by app/crypto.py only
  expires_at INTEGER, view_cap INTEGER, views INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0);

CREATE TABLE IF NOT EXISTS grants(user_id INTEGER, item_id INTEGER, granted_by INTEGER);

CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, ts INTEGER, user_id INTEGER, action TEXT, item_id INTEGER,
  result TEXT, detail TEXT, prev_hash TEXT, tag TEXT);                -- written by app/audit.py only

CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, session_id TEXT, ts INTEGER);  -- app/security.py replay
