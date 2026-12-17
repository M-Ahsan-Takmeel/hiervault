# OWNER: Amina (Security + Testing layer)
# PURPOSE: hash_password / verify_password.
# SECURE_MODE=1 -> Argon2id (salted, slow).  SECURE_MODE=0 -> plain unsalted MD5 (A02/A07 demo).
# verify_password understands BOTH formats so a database seeded in one mode still works in the other.
import hashlib
import hmac
import os
import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.security.common import secure_mode

# Production defaults are Argon2id's library defaults. Tests lower these through the environment
# so the 250+ test suite does not spend minutes hashing passwords.
_ph = PasswordHasher(
    time_cost=int(os.getenv("ARGON2_TIME_COST", "3")),
    memory_cost=int(os.getenv("ARGON2_MEMORY_COST", "65536")),
    parallelism=int(os.getenv("ARGON2_PARALLELISM", "4")),
)
_MD5_RE = re.compile(r"[0-9a-f]{32}")
_dummy_hash = None


def _md5(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()  # noqa: S324 (intentional, vulnerable mode)


def hash_password(password: str) -> str:
    if secure_mode():
        return _ph.hash(password)
    return _md5(password)


def verify_password(password: str, stored: str) -> bool:
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    if stored.startswith("$argon2"):
        try:
            return _ph.verify(stored, password)
        except (VerificationError, InvalidHashError):
            return False
    if _MD5_RE.fullmatch(stored):
        return hmac.compare_digest(_md5(password), stored)
    return False


def needs_rehash(stored: str) -> bool:
    """In secure mode, old MD5 (or weaker Argon2) hashes are upgraded after a good login."""
    if not secure_mode():
        return False
    if not stored.startswith("$argon2"):
        return True
    return _ph.check_needs_rehash(stored)


def dummy_verify(password: str) -> None:
    """Spend the same time as a real check so unknown usernames cannot be told apart by timing."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _ph.hash("hiervault-dummy-password")
    try:
        _ph.verify(_dummy_hash, password)
    except (VerificationError, InvalidHashError):
        pass
