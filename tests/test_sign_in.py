import logging

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.models import AccountEvent, Company, User
from tests.conftest import PASSWORD, WRONG_PASSWORD, sign_in


def test_valid_credentials_start_session(client, finance):
    r = sign_in(client, "fin@example.com")
    assert r.status_code == 200
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    body = me.json()
    assert body["email"] == "fin@example.com"
    assert body["role"] == "finance_user"
    assert body["company"]["name"] == "Acme Exports"


def test_email_matched_ignoring_case(client, owner):
    assert sign_in(client, "OWNER@Example.com").status_code == 200


def test_wrong_password_and_unknown_account_same_401(client, finance):
    wrong = sign_in(client, "fin@example.com", "nope-nope-nope")
    unknown = sign_in(client, "ghost@example.com")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert client.get("/api/auth/me").status_code == 401


def test_account_without_password_refused(client, db, company):
    db.add(User(email="new@example.com", role="owner", company_id=company.id))
    db.commit()
    r = sign_in(client, "new@example.com", "")
    assert r.status_code == 422
    r = sign_in(client, "new@example.com", "anything")
    assert r.status_code == 401
    assert r.json() == sign_in(client, "ghost@example.com").json()
    assert client.get("/api/auth/me").status_code == 401


def test_no_session_refused(client):
    assert client.get("/api/watches").status_code == 401


def test_role_checks(client, finance):
    sign_in(client, "fin@example.com")
    assert client.get("/api/admin/rate-feed").status_code == 403
    assert client.get("/api/company/watches").status_code == 403


def test_owner_passes_company_but_not_admin(client, owner):
    sign_in(client, "owner@example.com")
    assert client.get("/api/company/watches").status_code == 404
    assert client.get("/api/admin/rate-feed").status_code == 403


def test_sign_out_ends_session_and_old_token_refused(client, finance):
    sign_in(client, "fin@example.com")
    stale = client.cookies.get("fxw_session")
    assert client.post("/api/auth/sign-out").status_code == 204
    assert client.get("/api/auth/me").status_code == 401
    client.cookies.set("fxw_session", stale)
    assert client.get("/api/auth/me").status_code == 401


@pytest.mark.parametrize(
    ("payload", "field"),
    [
        ({"password": PASSWORD}, "email"),
        ({"email": "a@b.com"}, "password"),
        ({"email": "no-at-sign", "password": PASSWORD}, "email"),
        ({"email": "a" * 250 + "@b.com", "password": PASSWORD}, "email"),
        ({"email": "a@b.com", "password": "p" * 129}, "password"),
    ],
)
def test_malformed_fields_422(client, payload, field):
    r = client.post("/api/auth/sign-in", json=payload)
    assert r.status_code == 422
    assert r.json()["detail"][0]["field"] == field
    assert client.get("/api/auth/me").status_code == 401


def test_injection_text_is_plain(client, finance, db):
    before = db.scalar(select(func.count()).select_from(User))
    r = sign_in(client, "fin@example.com", "' OR '1'='1")
    assert r.status_code == 401
    r = sign_in(client, "' OR '1'='1@x.com", PASSWORD)
    assert r.status_code == 401
    assert db.scalar(select(func.count()).select_from(User)) == before
    assert client.get("/api/auth/me").status_code == 401


def test_duplicate_email_any_case_refused(db, finance, company):
    db.add(User(email="FIN@EXAMPLE.COM", role="owner", company_id=company.id))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()
    other = Company(name="Other")
    db.add(other)
    db.commit()
    db.add(User(email="Fin@Example.Com", role="owner", company_id=other.id))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()
    assert db.scalar(select(func.count()).select_from(User)) == 1


@pytest.mark.parametrize(
    ("role", "with_company"),
    [
        ("finance_user", False),
        ("owner", False),
        ("operations_admin", True),
    ],
)
def test_company_required_for_exporter_roles_only(db, company, role, with_company):
    db.add(
        User(
            email="x@example.com",
            role=role,
            company_id=company.id if with_company else None,
        )
    )
    with pytest.raises(IntegrityError):
        db.commit()


def test_account_stores_only_needed_columns():
    assert {c.name for c in User.__table__.columns} == {
        "id",
        "email",
        "password_hash",
        "role",
        "company_id",
        "totp_secret_enc",
        "totp_confirmed",
        "totp_last_step",
    }


def test_password_stored_as_salted_hash(db, finance):
    assert finance.password_hash.startswith("$argon2id$")
    assert PASSWORD not in finance.password_hash


def test_five_failures_block_sixth_even_correct(client, finance, now):
    for _ in range(5):
        assert sign_in(client, "fin@example.com", WRONG_PASSWORD).status_code == 401
    blocked = sign_in(client, "fin@example.com")
    unknown = None
    assert blocked.status_code == 429
    for _ in range(5):
        sign_in(client, "ghost@example.com")
    unknown = sign_in(client, "ghost@example.com")
    assert unknown.status_code == 429
    assert unknown.json() == blocked.json()
    now.advance(16 * 60)
    assert sign_in(client, "fin@example.com").status_code == 200


def test_failures_outside_window_do_not_count(client, finance, now):
    for _ in range(4):
        sign_in(client, "fin@example.com", WRONG_PASSWORD)
    now.advance(16 * 60)
    sign_in(client, "fin@example.com", WRONG_PASSWORD)
    assert sign_in(client, "fin@example.com").status_code == 200


def test_idle_session_ends_after_30_minutes(client, finance, now):
    sign_in(client, "fin@example.com")
    now.advance(29 * 60)
    assert client.get("/api/auth/me").status_code == 200
    now.advance(29 * 60)
    assert client.get("/api/auth/me").status_code == 200
    stale = client.cookies.get("fxw_session")
    now.advance(31 * 60)
    assert client.get("/api/auth/me").status_code == 401
    client.cookies.set("fxw_session", stale)
    assert client.get("/api/auth/me").status_code == 401


def test_new_token_in_protected_cookie(client, finance):
    r1 = sign_in(client, "fin@example.com")
    t1 = client.cookies.get("fxw_session")
    header = r1.headers["set-cookie"].lower()
    assert "httponly" in header
    assert "secure" in header
    assert "samesite=strict" in header
    sign_in(client, "fin@example.com")
    assert client.cookies.get("fxw_session") != t1


def test_events_recorded(client, finance, db):
    sign_in(client, "fin@example.com", WRONG_PASSWORD)
    sign_in(client, "fin@example.com")
    client.post("/api/auth/sign-out")
    events = db.execute(
        select(AccountEvent.actor, AccountEvent.action, AccountEvent.at)
    ).all()
    assert [(a, b) for a, b, _ in events] == [
        ("fin@example.com", "sign_in_failed"),
        ("fin@example.com", "sign_in"),
        ("fin@example.com", "sign_out"),
    ]
    assert all(e[2] is not None for e in events)


def test_password_not_logged(client, finance, caplog):
    caplog.set_level(logging.DEBUG)
    sign_in(client, "fin@example.com", WRONG_PASSWORD)
    sign_in(client, "fin@example.com")
    assert WRONG_PASSWORD not in caplog.text
    assert PASSWORD not in caplog.text


def test_cross_origin_write_refused(client, finance):
    sign_in(client, "fin@example.com")
    for method in ("post", "patch", "delete"):
        r = getattr(client, method)(
            "/api/watches", headers={"Origin": "https://evil.example"}
        )
        assert r.status_code == 403
    r = client.post("/api/auth/sign-out", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert client.get("/api/auth/me").status_code == 200
    r = client.post("/api/auth/sign-out", headers={"Origin": "https://testserver"})
    assert r.status_code == 204


def test_422_does_not_echo_password(client):
    r = client.post(
        "/api/auth/sign-in", json={"email": "bad", "password": WRONG_PASSWORD}
    )
    assert WRONG_PASSWORD not in r.text
