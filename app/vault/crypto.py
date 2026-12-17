# OWNER: Kundi (Database layer)
# PURPOSE: envelope encryption for item content (A02/A08).
#   SECURE_MODE=1 : random AES-256-GCM data key per item, wrapped (encrypted) with MASTER_KEY.
#                   item_id + classification are bound in as GCM associated data (AAD), so
#                   swapping one item's ciphertext for another's, or editing its classification
#                   column directly in the DB, makes decryption fail instead of silently succeeding.
#   SECURE_MODE=0 : plaintext is stored as-is, no key at all (A02 demo).
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

from app.security.common import secure_mode


class DecryptionError(Exception):
    """Raised when content cannot be decrypted: wrong key, tampered ciphertext, or wrong AAD."""


def _master_key() -> bytes:
    raw = (current_app.config.get("MASTER_KEY") if current_app else None) or os.getenv("MASTER_KEY")
    if not raw:
        raise RuntimeError(
            "MASTER_KEY is not set. Generate one with:\n"
            "  python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\"\n"
            "and put it in .env as MASTER_KEY=... (never commit this file or log this value)."
        )
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise RuntimeError("MASTER_KEY must decode to exactly 32 bytes (AES-256).")
    return key


def _aad(item_id, classification) -> bytes:
    return f"{item_id}:{classification}".encode("utf-8")


def encrypt_item(plaintext: bytes, item_id: int, classification: int) -> dict:
    """Returns {ciphertext, nonce, wrapped_key, wrap_nonce} ready to store in the items table."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")

    if not secure_mode():
        # INTENTIONALLY VULNERABLE: stored as plaintext, no key material at all.
        return {"ciphertext": plaintext, "nonce": b"", "wrapped_key": b"", "wrap_nonce": b""}

    data_key = AESGCM.generate_key(bit_length=256)
    data_nonce = os.urandom(12)
    aad = _aad(item_id, classification)
    ciphertext = AESGCM(data_key).encrypt(data_nonce, plaintext, aad)

    wrap_nonce = os.urandom(12)
    wrapped_key = AESGCM(_master_key()).encrypt(wrap_nonce, data_key, aad)

    return {"ciphertext": ciphertext, "nonce": data_nonce, "wrapped_key": wrapped_key, "wrap_nonce": wrap_nonce}


def decrypt_item(item_row: dict) -> bytes:
    """item_row needs: ciphertext, nonce, wrapped_key, wrap_nonce, id, classification.
    Raises DecryptionError on any tamper (ciphertext, wrapped_key, or a changed classification column)."""
    if not secure_mode():
        return item_row["ciphertext"]

    aad = _aad(item_row["id"], item_row["classification"])
    try:
        data_key = AESGCM(_master_key()).decrypt(item_row["wrap_nonce"], item_row["wrapped_key"], aad)
        return AESGCM(data_key).decrypt(item_row["nonce"], item_row["ciphertext"], aad)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("ciphertext or key material failed verification") from exc
