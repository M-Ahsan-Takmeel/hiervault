# OWNER: Ahsan (Backend, access control & encryption)
# PURPOSE: AES-256-GCM envelope encryption for item content plus the transactional item
# sealing service. Nothing outside this module touches the ciphertext columns directly.
#
# SECURE_MODE=1:
#   * A random AES-256 data key encrypts each item's content with AES-256-GCM.
#   * The data key is itself encrypted (wrapped) with MASTER_KEY, also with AES-256-GCM.
#   * item_id + classification are bound in as GCM associated data (AAD), so swapping one
#     item's ciphertext into another row, or editing its classification column directly in
#     the database, fails authentication instead of silently succeeding.
#   * Each GCM operation uses its own fresh 96-bit random nonce.
# SECURE_MODE=0 (intentionally vulnerable classroom demo, A02):
#   * Plaintext is stored directly with no key material at all.
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

from app import db
from app.security import secure_mode


class DecryptionError(Exception):
    """Raised when content cannot be decrypted: wrong key, tampered ciphertext, or wrong AAD."""


# ---------------------------------------------------------------- AES-256-GCM envelope crypto
def master_key_bytes() -> bytes:
    """Decode MASTER_KEY from app config or the environment; fail with a useful message."""
    raw = (current_app.config.get("MASTER_KEY") if current_app else None) or os.getenv("MASTER_KEY")
    if not raw:
        raise RuntimeError(
            "MASTER_KEY is not set. Generate one with:\n"
            "  python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\"\n"
            "and put it in .env as MASTER_KEY=... (never commit this file or log this value)."
        )
    return decode_master_key(raw)


def decode_master_key(raw) -> bytes:
    """Base64 transports random bytes as text. It provides no secrecy."""
    try:
        key = base64.b64decode(raw, validate=True)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("MASTER_KEY must be valid Base64.") from exc
    if len(key) != 32:
        raise RuntimeError("MASTER_KEY must decode to exactly 32 bytes (AES-256).")
    return key


def item_aad(item_id, classification) -> bytes:
    """Bind ciphertext to this row's id and current security label."""
    return f"{item_id}:{classification}".encode("utf-8")


def encrypt_item(plaintext: bytes, item_id: int, classification: int) -> dict:
    """Return {ciphertext, nonce, wrapped_key, wrap_nonce} ready for the items table."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")

    if not secure_mode():
        # SECURE_MODE=0 (intentionally vulnerable): stored as plaintext, no key material at all.
        return {"ciphertext": plaintext, "nonce": b"", "wrapped_key": b"", "wrap_nonce": b""}

    # A fresh data key protects one item. GCM also produces a tag that
    # authenticates the bytes and the public row context (AAD).
    data_key = AESGCM.generate_key(bit_length=256)
    data_nonce = os.urandom(12)
    aad = item_aad(item_id, classification)
    ciphertext = AESGCM(data_key).encrypt(data_nonce, plaintext, aad)

    # Only the encrypted copy of the data key goes into SQLite. Wrapping is
    # a separate GCM operation, so it needs its own fresh 96-bit nonce.
    wrap_nonce = os.urandom(12)
    wrapped_key = AESGCM(master_key_bytes()).encrypt(wrap_nonce, data_key, aad)

    return {"ciphertext": ciphertext, "nonce": data_nonce,
            "wrapped_key": wrapped_key, "wrap_nonce": wrap_nonce}


def decrypt_item(item_row: dict) -> bytes:
    """Decrypt one item row. Needs: ciphertext, nonce, wrapped_key, wrap_nonce, id, classification.

    Raises DecryptionError on any tamper (ciphertext, wrapped_key, or a changed classification column).
    """
    if not secure_mode():
        return item_row["ciphertext"]

    aad = item_aad(item_row["id"], item_row["classification"])
    try:
        data_key = AESGCM(master_key_bytes()).decrypt(item_row["wrap_nonce"], item_row["wrapped_key"], aad)
        return AESGCM(data_key).decrypt(item_row["nonce"], item_row["ciphertext"], aad)
    # SQLite permits NULL and non-binary values in these columns. Treat
    # malformed records like a failed tag: release no partial plaintext.
    except (InvalidTag, ValueError, TypeError, KeyError) as exc:
        raise DecryptionError("ciphertext or key material failed verification") from exc


# ---------------------------------------------------------------- transactional sealing service
class ItemChanged(Exception):
    """The item changed after authorization. The caller must check access again."""


def _seal_item_row(conn, item_id, classification, plaintext):
    """Write all parts of an encrypted record together, under the caller's transaction."""
    sealed = encrypt_item(plaintext, item_id, classification)
    conn.execute(
        "UPDATE items SET classification=?, ciphertext=?, nonce=?, wrapped_key=?, wrap_nonce=? WHERE id=?",
        (classification, sealed["ciphertext"], sealed["nonce"], sealed["wrapped_key"],
         sealed["wrap_nonce"], item_id),
    )


def save_item(meta: dict, plaintext: bytes) -> int:
    """Insert one item and encrypt its content in one transaction. Returns the new item id.

    meta: title, type, department_id, classification, integrity, owner_id,
    and optionally expires_at, view_cap.
    """
    # GCM needs the database-assigned id to bind the content to this row.
    # Reserve it and finish encryption in ONE transaction. If encryption
    # fails, SQLite rolls back the reservation, leaving no empty document.
    conn = db.get_db()
    with conn:
        item_id = conn.execute(
            "INSERT INTO items(title,type,department_id,classification,integrity,owner_id,expires_at,view_cap)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (meta["title"], meta["type"], meta["department_id"], meta["classification"],
             meta["integrity"], meta["owner_id"], meta.get("expires_at"), meta.get("view_cap")),
        ).lastrowid
        _seal_item_row(conn, item_id, meta["classification"], plaintext)
        return item_id


def load_item_plaintext(item_id: int) -> bytes:
    """Load and verify one item's content. Raises DecryptionError if the row was tampered with."""
    row = db.get_item_row(item_id)
    if row is None:
        raise LookupError(f"no item with id {item_id}")
    return decrypt_item(row)


def _lock_item_row(conn, item_id, expected):
    # Take the SQLite writer lock BEFORE reading, so a simultaneous edit
    # and declassification cannot mix old content with a new security label.
    conn.execute("BEGIN IMMEDIATE")
    row = db.get_item_row(item_id)
    if row is None:
        raise LookupError(f"no item with id {item_id}")
    if expected and any(row[key] != expected[key]
                        for key in ("classification", "department_id", "integrity", "revoked")):
        raise ItemChanged
    return row


def update_item_content(item_id: int, plaintext: bytes, expected=None) -> None:
    """Replace an item's content, re-encrypting it under the locked current classification."""
    conn = db.get_db()
    with conn:
        row = _lock_item_row(conn, item_id, expected)
        _seal_item_row(conn, item_id, row["classification"], plaintext)


def declassify_item(item_id: int, new_classification: int, expected=None) -> None:
    """Change an item's classification AND re-seal its content atomically.

    The classification is bound into the GCM associated data (item_aad), so changing only the
    column (db.set_item_classification) makes the item permanently undecryptable. Here the content is
    decrypted under the OLD classification (refusing to bless an already-tampered item - it raises
    DecryptionError) and encrypted again under the new one, in a single UPDATE.
    """
    conn = db.get_db()
    with conn:
        row = _lock_item_row(conn, item_id, expected)
        _seal_item_row(conn, item_id, new_classification, decrypt_item(row))
