"""Sign-in, sign-out, current user and second-factor routes."""

import logging
from datetime import UTC
from typing import Annotated

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session as DbSession

from app import audit, clock, sessions
from app.db import get_db
from app.models import ROLE_OPERATIONS_ADMIN, Company, User
from app.security import (
    decrypt_secret,
    encrypt_secret,
    match_totp_step,
    new_totp_key,
    totp_uri,
    verify_password,
)

logger = logging.getLogger("fxw.auth")
router = APIRouter(prefix="/api/auth", tags=["auth"])

SIGN_IN_KIND = "sign_in"
CODE_KIND = "code"


class SignInRequest(BaseModel):
    """Credentials posted to sign in."""

    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def email_has_at_sign(cls, value: str) -> str:
        """Require an '@' with text on both sides."""
        local, sep, domain = value.partition("@")
        if not sep or not local or not domain:
            raise ValueError("must be an email address")
        return value


class CodeRequest(BaseModel):
    """A 6-digit authenticator code."""

    code: str = Field(pattern=r"^[0-9]{6}$")


def _too_many() -> HTTPException:
    """Return the 429 used for every blocked sign-in or code."""
    return HTTPException(
        status_code=429,
        detail="Too many attempts, try again later",
        headers={"Retry-After": "900"},
    )


def pending_login(
    db: Annotated[DbSession, Depends(get_db)],
    fxw_pending: Annotated[str | None, Cookie()] = None,
) -> User:
    """Return the admin waiting for a second factor, or refuse with 401."""
    user = sessions.pending_user(db, fxw_pending)
    if user is None:
        raise HTTPException(status_code=401, detail="Sign-in has expired")
    return user


@router.post("/sign-in")
def sign_in(
    body: SignInRequest,
    request: Request,
    response: Response,
    db: Annotated[DbSession, Depends(get_db)],
) -> dict:
    """Check the password and start a session, or hold it for the second factor."""
    key = body.email.lower()
    if audit.is_blocked(db, SIGN_IN_KIND, key):
        raise _too_many()
    user = db.scalar(select(User).where(func.lower(User.email) == key))
    if not verify_password(body.password, user.password_hash if user else None):
        audit.record_failure(db, SIGN_IN_KIND, key)
        audit.record_event(db, body.email, "sign_in_failed")
        db.commit()
        logger.info("sign-in refused")
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    old_token = request.cookies.get(sessions.SESSION_COOKIE)
    if old_token:
        sessions.end_session(db, old_token)
    if user.role == ROLE_OPERATIONS_ADMIN:
        sessions.start_pending(db, response, user)
        audit.record_event(db, user.email, "password_accepted")
        db.commit()
        logger.info("password accepted, second factor needed")
        return {
            "status": "second_factor_required"
            if user.totp_confirmed
            else "second_factor_setup_required"
        }
    sessions.start_session(db, response, user)
    audit.record_event(db, user.email, "sign_in")
    db.commit()
    logger.info("sign-in succeeded")
    return {"status": "signed_in"}


@router.post("/sign-out", status_code=204)
def sign_out(
    request: Request,
    response: Response,
    db: Annotated[DbSession, Depends(get_db)],
) -> None:
    """End the current session."""
    user = request.state.user
    sessions.end_session(db, request.cookies[sessions.SESSION_COOKIE])
    audit.record_event(db, user.email, "sign_out")
    db.commit()
    response.delete_cookie(sessions.SESSION_COOKIE, path="/")


@router.get("/me")
def me(request: Request, db: Annotated[DbSession, Depends(get_db)]) -> dict:
    """Return the signed-in user's email, role and company."""
    user = request.state.user
    company = None
    if user.company_id is not None:
        row = db.get(Company, user.company_id)
        company = {"id": row.id, "name": row.name}
    return {"email": user.email, "role": user.role, "company": company}


@router.post("/second-factor/enrol")
def enrol(
    user: Annotated[User, Depends(pending_login)],
    db: Annotated[DbSession, Depends(get_db)],
    request: Request,
) -> dict:
    """Issue a setup key for an admin who has no confirmed authenticator."""
    if user.totp_confirmed:
        raise HTTPException(status_code=409, detail="Authenticator already set up")
    key = new_totp_key()
    user.totp_secret_enc = encrypt_secret(request.app.state.settings.secret_keys, key)
    db.add(user)
    audit.record_event(db, user.email, "second_factor_enrolled")
    db.commit()
    return {"setup_key": key, "otpauth_uri": totp_uri(key, user.email)}


@router.post("/second-factor")
def second_factor(
    body: CodeRequest,
    request: Request,
    response: Response,
    user: Annotated[User, Depends(pending_login)],
    db: Annotated[DbSession, Depends(get_db)],
    fxw_pending: Annotated[str | None, Cookie()] = None,
) -> dict:
    """Verify an authenticator code and start the session."""
    key = str(user.id)
    if audit.is_blocked(db, CODE_KIND, key):
        raise _too_many()
    step = None
    if user.totp_secret_enc:
        secret = decrypt_secret(
            request.app.state.settings.secret_keys, user.totp_secret_enc
        )
        step = match_totp_step(
            secret, body.code, clock.utcnow().replace(tzinfo=UTC).timestamp()
        )
    claimed = False
    if step is not None:
        # Atomic claim, so a code (or an older one) cannot be used twice.
        result = db.execute(
            update(User)
            .where(
                User.id == user.id,
                (User.totp_last_step.is_(None)) | (User.totp_last_step < step),
            )
            .values(totp_last_step=step, totp_confirmed=True)
        )
        claimed = result.rowcount == 1
    if not claimed:
        audit.record_failure(db, CODE_KIND, key)
        audit.record_event(db, user.email, "second_factor_refused")
        db.commit()
        logger.info("second factor refused")
        raise HTTPException(status_code=401, detail="Code is not correct")
    sessions.finish_pending(db, fxw_pending, response)
    sessions.start_session(db, response, user)
    audit.record_event(db, user.email, "sign_in")
    db.commit()
    logger.info("second factor accepted")
    return {"status": "signed_in"}
