# OWNER: Kundi (Database layer)
# PURPOSE: tamper-evident audit log.
#
#   SECURE_MODE=0: plain rows, no chain at all - any row can be edited or deleted undetected (A09 demo).
#
#   SECURE_MODE=1: ORIGINAL CONTRIBUTION - key-evolving (forward-secure) HMAC chain:
#
#       Tag_i   = HMAC_SHA256(K_i, entry_i || Tag_{i-1})
#       K_{i+1} = SHA256(K_i || "ratchet")        and K_i is then OVERWRITTEN
#
#   The server keeps ONLY the current key, in a small state file next to the database (never in the
#   DB). Right after Tag_i is computed the file is rewritten with K_{i+1}, so K_i no longer exists on
#   the server. SHA-256 cannot be run backwards, so someone who breaks in later and steals the state
#   file can seal NEW entries but cannot forge or alter entries that were sealed before.
#
#   Verification replays the ratchet from K_0 = SHA256(AUDIT_SEED). IMPORTANT: for the forward
#   security to hold, AUDIT_SEED must be held by the auditor (offline) and removed from the server
#   once the chain is started; verify_chain(seed=...) takes it as an argument. In the class demo it
#   stays in .env for convenience, which still gives tamper detection and truncation detection but
#   NOT forward security against an attacker who reads .env.
#
#   Truncation (deleting the newest rows) is caught two ways: the state file's counter is ahead of the
#   rows left in the DB, and periodic checkpoints (latest tag written outside the DB) point at rows
#   that no longer exist.
import hashlib
import hmac
import json
import os
import threading
import time

from flask import current_app, has_app_context

from app import db
from app.security.common import secure_mode

_SEED_ENV = "AUDIT_SEED"                    # root secret; K_0 = SHA256(seed)
CHECKPOINT_PATH = "audit_checkpoint.txt"    # legacy fallback name; see _checkpoint_path()
CHECKPOINT_EVERY = 5                        # write a checkpoint every N sealed entries
GENESIS_TAG = "GENESIS"

# One writer at a time: two threads reading the same "last row" would seal two entries with the same
# key index and the chain would then look tampered with when it is not.
_LOCK = threading.RLock()


# ---------------------------------------------------------------- paths (per database, so two
# databases - e.g. two test runs or demos - never share key state or checkpoints)
def _db_path() -> str:
    if has_app_context():
        return str(current_app.config.get("DATABASE") or "hiervault.db")
    return os.getenv("DATABASE", "hiervault.db")


def _state_path() -> str:
    return os.getenv("AUDIT_STATE_PATH") or _db_path() + ".auditkey"


def _checkpoint_path() -> str:
    return os.getenv("AUDIT_CHECKPOINT_PATH") or _db_path() + ".checkpoint"


# ---------------------------------------------------------------- key handling
def _clean(text, limit=500) -> str:
    return "".join(ch for ch in str(text) if ch.isprintable())[:limit]


def _seed_key(seed=None) -> bytes:
    seed = seed or os.getenv(_SEED_ENV)
    if not seed:
        raise RuntimeError("AUDIT_SEED is not set (needed to start or verify the audit chain).")
    return hashlib.sha256(seed.encode("utf-8")).digest()


def _ratchet(key: bytes) -> bytes:
    return hashlib.sha256(key + b"ratchet").digest()


def _load_state():
    try:
        with open(_state_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return {"index": int(data["index"]), "key": bytes.fromhex(data["key"])}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _store_state(index: int, key: bytes) -> None:
    """Atomically replace the state file, so the previous key is gone as soon as the new one is in."""
    path = _state_path()
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"index": index, "key": key.hex()}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _current_key(count: int):
    """(index, key) to seal the NEXT entry. `count` is the number of rows already in the log."""
    state = _load_state()
    if state is None:
        # First entry ever, or the state file was lost: rebuild from the seed (needs AUDIT_SEED).
        key = _seed_key()
        for _ in range(count):
            key = _ratchet(key)
        return count, key
    index, key = state["index"], state["key"]
    while index < count:          # crashed between inserting a row and saving the state: catch up
        key, index = _ratchet(key), index + 1
    # index > count means rows were deleted. Seal with the state's own index anyway: the new row will
    # then fail verification, which is exactly the alarm we want (verify_chain also flags it directly).
    return index, key


def _entry_bytes(ts, user_id, action, item_id, result, detail) -> bytes:
    material = "|".join(str(x) for x in (ts, user_id, action, item_id, result, detail))
    return material.encode("utf-8")


def _last_entry():
    return db.query_one("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1")


# ---------------------------------------------------------------- writing
def log_event(user_id, action, item_id=None, result="OK", detail=""):
    action, detail, result = _clean(action, 50), _clean(detail), _clean(result, 20)
    ts = int(time.time())

    if not secure_mode():
        db.execute(
            "INSERT INTO audit_log(ts,user_id,action,item_id,result,detail,prev_hash,tag)"
            " VALUES (?,?,?,?,?,?,?,?)", (ts, user_id, action, item_id, result, detail, "", ""))
        return

    with _LOCK:
        count = db.query_one("SELECT COUNT(*) AS n FROM audit_log")["n"]
        last = _last_entry()
        prev_tag = last["tag"] if last else GENESIS_TAG

        index, key = _current_key(count)
        entry = _entry_bytes(ts, user_id, action, item_id, result, detail)
        tag = hmac.new(key, entry + prev_tag.encode("utf-8"), hashlib.sha256).hexdigest()

        db.execute(
            "INSERT INTO audit_log(ts,user_id,action,item_id,result,detail,prev_hash,tag) VALUES (?,?,?,?,?,?,?,?)",
            (ts, user_id, action, item_id, result, detail, prev_tag, tag))
        _store_state(index + 1, _ratchet(key))   # K_i is overwritten here: it no longer exists on disk
        del key

        if (count + 1) % CHECKPOINT_EVERY == 0:
            write_checkpoint(count + 1, tag)


# ---------------------------------------------------------------- verifying
def verify_chain(seed=None):
    """Replays the whole chain. Returns {ok, first_broken_id, checked}.
    `seed` (optional) is the auditor's copy of AUDIT_SEED; defaults to the environment variable.
    In vulnerable mode there is no chain, so this always reports ok (nothing CAN be detected)."""
    rows = [dict(r) for r in db.query_all("SELECT * FROM audit_log ORDER BY id")]
    if not secure_mode():
        return {"ok": True, "first_broken_id": None, "checked": len(rows)}

    def broken(row_id):
        return {"ok": False, "first_broken_id": row_id, "checked": len(rows)}

    key = _seed_key(seed)
    prev_tag = GENESIS_TAG
    for row in rows:
        entry = _entry_bytes(row["ts"], row["user_id"], row["action"], row["item_id"], row["result"], row["detail"])
        expected = hmac.new(key, entry + prev_tag.encode("utf-8"), hashlib.sha256).hexdigest()
        stored = str(row["tag"] or "").encode("utf-8")       # bytes: compare_digest rejects non-ASCII str
        if row["prev_hash"] != prev_tag or not hmac.compare_digest(stored, expected.encode("utf-8")):
            return broken(row["id"])
        prev_tag = row["tag"]
        key = _ratchet(key)

    # Truncation check 1: the key counter says more entries were sealed than the DB still holds.
    state = _load_state()
    if state and state["index"] > len(rows):
        return broken(len(rows) + 1)

    # Truncation check 2: the newest checkpoint (stored outside the DB).
    # NOTE: this runs even when the table is completely empty - wiping the whole log must not pass.
    checkpoint = read_checkpoint()
    if checkpoint:
        if checkpoint["entry_id"] > len(rows):
            return broken(len(rows) + 1)
        if rows[checkpoint["entry_id"] - 1]["tag"] != checkpoint["tag"]:
            return broken(checkpoint["entry_id"])
    return {"ok": True, "first_broken_id": None, "checked": len(rows)}


# ---------------------------------------------------------------- checkpoints (anti-truncation)
def write_checkpoint(entry_id: int, tag: str, path: str = None) -> None:
    with open(path or _checkpoint_path(), "a", encoding="utf-8") as f:
        f.write(f"{entry_id},{tag}\n")
        f.flush()
        os.fsync(f.fileno())


def read_checkpoint(path: str = None):
    """Returns the LAST well-formed checkpoint line as {entry_id, tag}, or None if there is none."""
    path = path or _checkpoint_path()
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    for line in reversed(lines):
        try:
            entry_id, tag = line.split(",", 1)
            entry_id = int(entry_id)
        except ValueError:
            continue
        if entry_id >= 1:
            return {"entry_id": entry_id, "tag": tag}
    return None
