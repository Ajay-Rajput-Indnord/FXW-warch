import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app.cli import rotate_keys
from app.config import parse_key_ring
from app.models import User
from app.security import decrypt_secret, encrypt_secret, needs_rotation
from tests.conftest import ADMIN_TOTP_KEY


def _ring(*ids):
    return tuple((i, Fernet.generate_key().decode()) for i in ids)


def test_ciphertext_names_the_key_that_made_it():
    ring = _ring("new", "old")
    stored = encrypt_secret(ring, "seed")
    assert stored.startswith("new$")
    assert "seed" not in stored
    assert decrypt_secret(ring, stored) == "seed"


def test_old_key_still_decrypts_after_rotation_of_ring():
    old = _ring("old")
    stored = encrypt_secret(old, "seed")
    ring = _ring("new") + old
    assert decrypt_secret(ring, stored) == "seed"
    assert needs_rotation(ring, stored)
    assert encrypt_secret(ring, "seed").startswith("new$")


def test_unknown_key_id_refused():
    stored = encrypt_secret(_ring("gone"), "seed")
    with pytest.raises(KeyError):
        decrypt_secret(_ring("other"), stored)


def test_rotate_keys_reencrypts_under_newest(app, db, confirmed_admin, settings):
    ring = _ring("k2") + settings.secret_keys
    assert rotate_keys(app.state.sessionmaker, ring) == 1
    db.expire_all()
    stored = db.scalar(
        select(User.totp_secret_enc).where(User.id == confirmed_admin.id)
    )
    assert stored.startswith("k2$")
    assert rotate_keys(app.state.sessionmaker, ring) == 0
    assert decrypt_secret(ring, stored) == ADMIN_TOTP_KEY


def test_parse_key_ring():
    key = Fernet.generate_key().decode()
    assert parse_key_ring(f"a:{key}, b:{key}") == (("a", key), ("b", key))
    for bad in ("nokey", f":{key}", f"a:{key},a:{key}", f"a.b:{key}"):
        with pytest.raises(ValueError):
            parse_key_ring(bad)
