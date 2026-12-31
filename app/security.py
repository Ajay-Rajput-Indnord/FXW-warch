"""Password hashing, token generation and authenticator-key protection."""

import hashlib
import hmac
import secrets

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet

_hasher = PasswordHasher()
# Verified against when no real hash exists, so timing does not reveal accounts.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

TOTP_STEP_SECONDS = 30
KEY_ID_SEPARATOR = "$"
# Encryption keys as (id, Fernet key) pairs, newest first.
KeyRing = tuple[tuple[str, str], ...]


def hash_password(password: str) -> str:
    """Return a salted Argon2id hash of the password."""
    return _hasher.hash(password)


def verify_password(password: str, stored_hash: str | None) -> bool:
    """Check a password against a stored hash; an empty hash never matches."""
    if not stored_hash:
        try:
            _hasher.verify(_DUMMY_HASH, password)
        except VerificationError:
            pass
        return False
    try:
        return _hasher.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def new_token() -> str:
    """Return a new random token for a cookie."""
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    """Return the hash under which a token is stored on the server."""
    return hashlib.sha256(token.encode()).hexdigest()


def encrypt_secret(keys: KeyRing, plain: str) -> str:
    """Encrypt an authenticator key with the newest key, tagged with its id."""
    key_id, key = keys[0]
    token = Fernet(key.encode()).encrypt(plain.encode()).decode()
    return f"{key_id}{KEY_ID_SEPARATOR}{token}"


def _split(stored: str) -> tuple[str, str]:
    """Split a stored value into its key id and Fernet token."""
    key_id, _, token = stored.partition(KEY_ID_SEPARATOR)
    return key_id, token


def decrypt_secret(keys: KeyRing, stored: str) -> str:
    """Decrypt a stored authenticator key with the key its id names."""
    key_id, token = _split(stored)
    for known_id, key in keys:
        if known_id == key_id:
            return Fernet(key.encode()).decrypt(token.encode()).decode()
    raise KeyError(f"No key with id {key_id!r} in the key ring")


def needs_rotation(keys: KeyRing, stored: str) -> bool:
    """Return True when the value was not written with the newest key."""
    return _split(stored)[0] != keys[0][0]


def new_totp_key() -> str:
    """Return a new base32 authenticator setup key."""
    return pyotp.random_base32()


def totp_uri(key: str, email: str) -> str:
    """Return the otpauth URI that authenticator apps read from a QR code."""
    return pyotp.TOTP(key).provisioning_uri(name=email, issuer_name="FX Rate Watch")


def match_totp_step(key: str, code: str, now_ts: float) -> int | None:
    """Return the time step the code is valid for (one step either side), or None."""
    totp = pyotp.TOTP(key, interval=TOTP_STEP_SECONDS)
    current = int(now_ts // TOTP_STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        expected = totp.at(step * TOTP_STEP_SECONDS)
        if hmac.compare_digest(expected, code):
            return step
    return None
