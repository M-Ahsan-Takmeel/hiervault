# OWNER: Kundi (Database layer)
# PURPOSE: the only module that touches ciphertext columns directly. Everyone else (Ahsan's routes)
# calls these three functions and never sees crypto.py or the raw DB columns.
from app import db
from app.vault import crypto


def save_item(meta: dict, plaintext: bytes) -> int:
    """meta: title, type, department_id, classification, integrity, owner_id,
    and optionally expires_at, view_cap. Encrypts, inserts the row, returns its id."""
    item_id = db.execute(
        "INSERT INTO items(title, type, department_id, classification, integrity, owner_id,"
        " ciphertext, nonce, wrapped_key, wrap_nonce, expires_at, view_cap, views, revoked)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,0)",
        (meta["title"], meta["type"], meta["department_id"], meta["classification"], meta["integrity"],
         meta["owner_id"], b"", b"", b"", b"", meta.get("expires_at"), meta.get("view_cap")),
    )
    sealed = crypto.encrypt_item(plaintext, item_id, meta["classification"])
    db.execute(
        "UPDATE items SET ciphertext=?, nonce=?, wrapped_key=?, wrap_nonce=? WHERE id=?",
        (sealed["ciphertext"], sealed["nonce"], sealed["wrapped_key"], sealed["wrap_nonce"], item_id),
    )
    return item_id


def load_item_plaintext(item_id: int) -> bytes:
    """Raises crypto.DecryptionError if the row was tampered with."""
    row = db.get_item_row(item_id)
    if row is None:
        raise LookupError(f"no item with id {item_id}")
    return crypto.decrypt_item(row)


def update_item_content(item_id: int, plaintext: bytes) -> None:
    row = db.get_item_row(item_id)
    if row is None:
        raise LookupError(f"no item with id {item_id}")
    sealed = crypto.encrypt_item(plaintext, item_id, row["classification"])
    db.execute(
        "UPDATE items SET ciphertext=?, nonce=?, wrapped_key=?, wrap_nonce=? WHERE id=?",
        (sealed["ciphertext"], sealed["nonce"], sealed["wrapped_key"], sealed["wrap_nonce"], item_id),
    )


def declassify_item(item_id: int, new_classification: int) -> None:
    """Changes an item's classification AND re-seals it.

    The classification is bound into the GCM associated data (crypto._aad), so changing only the
    column (db.declassify_item) makes the item permanently undecryptable. Here the content is
    decrypted under the OLD classification (refusing to bless an already-tampered item - it raises
    crypto.DecryptionError) and encrypted again under the new one, in a single UPDATE."""
    row = db.get_item_row(item_id)
    if row is None:
        raise LookupError(f"no item with id {item_id}")
    plaintext = crypto.decrypt_item(row)
    sealed = crypto.encrypt_item(plaintext, item_id, new_classification)
    db.execute(
        "UPDATE items SET classification=?, ciphertext=?, nonce=?, wrapped_key=?, wrap_nonce=? WHERE id=?",
        (new_classification, sealed["ciphertext"], sealed["nonce"], sealed["wrapped_key"],
         sealed["wrap_nonce"], item_id),
    )
