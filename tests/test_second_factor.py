import logging
from datetime import UTC

import pyotp
from sqlalchemy import select

from app.cli import reset_second_factor
from app.models import AccountEvent, User
from tests.conftest import ADMIN_TOTP_KEY, PASSWORD, WRONG_PASSWORD, sign_in


def _code(key, offset=0):

    from app import clock

    return pyotp.TOTP(key).at(clock.utcnow().replace(tzinfo=UTC).timestamp() + offset)


def test_admin_password_holds_back_session(client, confirmed_admin):
    r = sign_in(client, "admin@example.com")
    assert r.status_code == 200
    assert r.json()["status"] == "second_factor_required"
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/admin/rate-feed").status_code == 401


def test_enrol_issues_key_then_409_once_confirmed(client, admin, db):
    r = sign_in(client, "admin@example.com")
    assert r.json()["status"] == "second_factor_setup_required"
    enrol = client.post("/api/auth/second-factor/enrol")
    assert enrol.status_code == 200
    key = enrol.json()["setup_key"]
    assert key in enrol.json()["otpauth_uri"]
    stored = db.scalar(select(User.totp_secret_enc))
    assert key not in stored
    ok = client.post("/api/auth/second-factor", json={"code": _code(key)})
    assert ok.status_code == 200
    assert client.get("/api/auth/me").json()["role"] == "operations_admin"
    # new sign-in: authenticator is confirmed now
    client.post("/api/auth/sign-out")
    sign_in(client, "admin@example.com")
    assert client.post("/api/auth/second-factor/enrol").status_code == 409


def test_valid_code_starts_session(client, confirmed_admin):
    sign_in(client, "admin@example.com")
    r = client.post("/api/auth/second-factor", json={"code": _code(ADMIN_TOTP_KEY)})
    assert r.status_code == 200
    assert "httponly" in r.headers["set-cookie"].lower()
    assert client.get("/api/auth/me").status_code == 200
    assert client.get("/api/company/watches").status_code == 403


def test_missing_or_malformed_code_422(client, confirmed_admin):
    sign_in(client, "admin@example.com")
    for payload in ({}, {"code": "12345"}, {"code": "1234567"}, {"code": "12345a"}):
        r = client.post("/api/auth/second-factor", json=payload)
        assert r.status_code == 422
        assert r.json()["detail"][0]["field"] == "code"
    assert client.get("/api/auth/me").status_code == 401


def test_wrong_expired_and_reused_codes_401(client, confirmed_admin):
    sign_in(client, "admin@example.com")
    assert (
        client.post("/api/auth/second-factor", json={"code": "000000"}).status_code
        == 401
    )
    old = _code(ADMIN_TOTP_KEY, -300)
    assert client.post("/api/auth/second-factor", json={"code": old}).status_code == 401
    good = _code(ADMIN_TOTP_KEY)
    assert (
        client.post("/api/auth/second-factor", json={"code": good}).status_code == 200
    )
    client.post("/api/auth/sign-out")
    sign_in(client, "admin@example.com")
    assert (
        client.post("/api/auth/second-factor", json={"code": good}).status_code == 401
    )
    assert client.get("/api/auth/me").status_code == 401


def test_five_wrong_codes_block_sixth(client, confirmed_admin, now):
    sign_in(client, "admin@example.com")
    for _ in range(5):
        assert (
            client.post("/api/auth/second-factor", json={"code": "000000"}).status_code
            == 401
        )
    r = client.post("/api/auth/second-factor", json={"code": _code(ADMIN_TOTP_KEY)})
    assert r.status_code == 429
    assert client.get("/api/auth/me").status_code == 401


def test_second_factor_expires_after_5_minutes(client, confirmed_admin, now):
    sign_in(client, "admin@example.com")
    now.advance(5 * 60 + 1)
    r = client.post("/api/auth/second-factor", json={"code": _code(ADMIN_TOTP_KEY)})
    assert r.status_code == 401
    assert "expired" in r.json()["detail"]
    assert client.post("/api/auth/second-factor/enrol").status_code == 401


def test_second_factor_without_password_step(client, confirmed_admin):
    r = client.post("/api/auth/second-factor", json={"code": "123456"})
    assert r.status_code == 401
    assert "expired" in r.json()["detail"]
    assert client.post("/api/auth/second-factor/enrol").status_code == 401


def test_finance_user_never_gets_pending(client, finance):
    sign_in(client, "fin@example.com")
    assert client.post("/api/auth/second-factor/enrol").status_code == 401


def test_new_password_still_requires_factor(client, db, confirmed_admin):
    from app.security import hash_password

    confirmed_admin.password_hash = hash_password(WRONG_PASSWORD)
    db.commit()
    r = sign_in(client, "admin@example.com", WRONG_PASSWORD)
    assert r.json()["status"] == "second_factor_required"


def test_reset_command(client, app, db, confirmed_admin):
    sign_in(client, "admin@example.com")
    client.post("/api/auth/second-factor", json={"code": _code(ADMIN_TOTP_KEY)})
    client.post("/api/auth/sign-out")
    sign_in(client, "admin@example.com")
    # a live session and a waiting sign-in in two clients
    from fastapi.testclient import TestClient

    other = TestClient(app, base_url="https://testserver")
    sign_in(other, "admin@example.com")
    assert reset_second_factor(app.state.sessionmaker, "admin@example.com")
    r = client.post("/api/auth/second-factor", json={"code": "123456"})
    assert r.status_code == 401
    assert "expired" in r.json()["detail"]
    r = sign_in(client, "admin@example.com")
    assert r.json()["status"] == "second_factor_setup_required"
    db.expire_all()
    ev = db.scalars(
        select(AccountEvent).where(AccountEvent.action == "second_factor_reset")
    ).one()
    assert ev.actor == "deployment-command"
    assert not reset_second_factor(app.state.sessionmaker, "ghost@example.com")


def test_reset_ends_live_sessions(client, app, confirmed_admin):
    sign_in(client, "admin@example.com")
    client.post("/api/auth/second-factor", json={"code": _code(ADMIN_TOTP_KEY)})
    assert client.get("/api/auth/me").status_code == 200
    reset_second_factor(app.state.sessionmaker, "admin@example.com")
    assert client.get("/api/auth/me").status_code == 401


def test_second_factor_events_recorded(client, admin, db):
    sign_in(client, "admin@example.com")
    key = client.post("/api/auth/second-factor/enrol").json()["setup_key"]
    client.post("/api/auth/second-factor", json={"code": "000000"})
    client.post("/api/auth/second-factor", json={"code": _code(key)})
    actions = db.scalars(select(AccountEvent.action)).all()
    assert "second_factor_enrolled" in actions
    assert "second_factor_refused" in actions
    assert all(a.actor == "admin@example.com" for a in db.scalars(select(AccountEvent)))


def test_code_and_key_not_logged(client, admin, caplog):
    caplog.set_level(logging.DEBUG)
    sign_in(client, "admin@example.com")
    key = client.post("/api/auth/second-factor/enrol").json()["setup_key"]
    code = _code(key)
    client.post("/api/auth/second-factor", json={"code": code})
    assert key not in caplog.text
    assert code not in caplog.text
    assert PASSWORD not in caplog.text
