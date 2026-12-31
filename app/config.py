"""Settings read from the environment; no secret has a default value."""

import os
import re
from dataclasses import dataclass

SESSION_IDLE_MINUTES = 30
PENDING_SIGN_IN_MINUTES = 5
ATTEMPT_LIMIT = 5
ATTEMPT_WINDOW_MINUTES = 15
KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,32}")


@dataclass(frozen=True)
class Settings:
    """Deployment settings for the API."""

    database_url: str
    secret_keys: tuple[tuple[str, str], ...]
    allowed_origins: tuple[str, ...] = ()


def parse_key_ring(value: str) -> tuple[tuple[str, str], ...]:
    """Parse 'id:key,id:key' into (id, Fernet key) pairs, newest first.

    The first pair encrypts new data; the others only decrypt data written
    before a rotation. Ids are 1 to 32 letters, digits, '_' or '-'.
    """
    ring = []
    for item in value.split(","):
        key_id, sep, key = item.strip().partition(":")
        if not sep or not KEY_ID_PATTERN.fullmatch(key_id) or not key:
            raise ValueError("FXW_SECRET_KEYS must look like 'id:key,id:key'")
        ring.append((key_id, key))
    if len({key_id for key_id, _ in ring}) != len(ring):
        raise ValueError("FXW_SECRET_KEYS has a repeated key id")
    return tuple(ring)


def load_settings() -> Settings:
    """Build settings from FXW_DATABASE_URL, FXW_SECRET_KEYS and FXW_ALLOWED_ORIGINS.

    FXW_SECRET_KEYS is a key ring of Fernet keys, newest first, that protects
    authenticator keys at rest. To rotate: put a new 'id:key' first, deploy,
    run 'python -m app.cli rotate-keys', then drop the old key.
    """
    origins = os.environ.get("FXW_ALLOWED_ORIGINS", "")
    return Settings(
        database_url=os.environ["FXW_DATABASE_URL"],
        secret_keys=parse_key_ring(os.environ["FXW_SECRET_KEYS"]),
        allowed_origins=tuple(o.strip() for o in origins.split(",") if o.strip()),
    )
