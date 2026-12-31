"""Shared fixtures: an app on in-memory SQLite and seeded accounts."""

import secrets

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app import clock
from app.config import Settings
from app.main import create_app
from app.models import Company, User
from app.security import encrypt_secret, hash_password

# Test credentials are generated for each run, never written in the repository.
PASSWORD = secrets.token_urlsafe(18)
WRONG_PASSWORD = secrets.token_urlsafe(18)
ADMIN_TOTP_KEY = pyotp.random_base32(32)


@pytest.fixture
def settings():
    return Settings(
        database_url="sqlite://",
        secret_keys=(("k1", Fernet.generate_key().decode()),),
    )


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def db(app):
    with app.state.sessionmaker() as session:
        yield session


@pytest.fixture
def client(app):
    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def now(monkeypatch):
    """A movable clock: call now.advance(seconds)."""
    state = {"t": clock.utcnow()}

    class Now:
        def advance(self, seconds):
            from datetime import timedelta

            state["t"] += timedelta(seconds=seconds)

    monkeypatch.setattr(clock, "utcnow", lambda: state["t"])
    return Now()


def _user(db, email, role, company_id=None, password=PASSWORD):
    user = User(
        email=email,
        role=role,
        company_id=company_id,
        password_hash=hash_password(password) if password else "",
    )
    db.add(user)
    db.commit()
    return user


@pytest.fixture
def company(db):
    row = Company(name="Acme Exports")
    db.add(row)
    db.commit()
    return row


@pytest.fixture
def finance(db, company):
    return _user(db, "fin@example.com", "finance_user", company.id)


@pytest.fixture
def owner(db, company):
    return _user(db, "owner@example.com", "owner", company.id)


@pytest.fixture
def admin(db):
    return _user(db, "admin@example.com", "operations_admin")


@pytest.fixture
def confirmed_admin(db, settings, admin):
    admin.totp_secret_enc = encrypt_secret(settings.secret_keys, ADMIN_TOTP_KEY)
    admin.totp_confirmed = True
    db.commit()
    return admin


def sign_in(client, email, password=PASSWORD):
    return client.post("/api/auth/sign-in", json={"email": email, "password": password})
