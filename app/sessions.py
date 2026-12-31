"""Server-side sessions and pending second-factor sign-ins."""

from datetime import timedelta

from fastapi import Response
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session as DbSession

from app import clock
from app.config import PENDING_SIGN_IN_MINUTES, SESSION_IDLE_MINUTES
from app.models import PendingSignIn, Session, User
from app.security import new_token, token_hash

SESSION_COOKIE = "fxw_session"
PENDING_COOKIE = "fxw_pending"


def _set_cookie(response: Response, name: str, value: str, path: str) -> None:
    """Set an HttpOnly, Secure, SameSite=Strict cookie that lasts for the browser."""
    response.set_cookie(
        name, value, httponly=True, secure=True, samesite="strict", path=path
    )


def start_session(db: DbSession, response: Response, user: User) -> None:
    """Create a session with a new random token and put it in the cookie."""
    token = new_token()
    db.add(
        Session(token_hash=token_hash(token), user_id=user.id, last_used=clock.utcnow())
    )
    _set_cookie(response, SESSION_COOKIE, token, "/")


def end_session(db: DbSession, token: str) -> None:
    """End the session that holds this token."""
    db.execute(
        update(Session)
        .where(Session.token_hash == token_hash(token), Session.ended.is_(None))
        .values(ended=clock.utcnow())
    )


def end_user_sessions(db: DbSession, user_id: int) -> None:
    """End every session and pending sign-in of an account."""
    db.execute(
        update(Session)
        .where(Session.user_id == user_id, Session.ended.is_(None))
        .values(ended=clock.utcnow())
    )
    db.execute(delete(PendingSignIn).where(PendingSignIn.user_id == user_id))


def user_for_session(db: DbSession, token: str) -> User | None:
    """Return the user of a live session and mark it used; end it if idle."""
    session = db.scalar(select(Session).where(Session.token_hash == token_hash(token)))
    if session is None or session.ended is not None:
        return None
    now = clock.utcnow()
    if now - session.last_used > timedelta(minutes=SESSION_IDLE_MINUTES):
        session.ended = now
        db.commit()
        return None
    session.last_used = now
    user = db.get(User, session.user_id)
    db.commit()
    return user


def start_pending(db: DbSession, response: Response, user: User) -> None:
    """Hold back the session until the second factor; replaces earlier pendings."""
    db.execute(delete(PendingSignIn).where(PendingSignIn.user_id == user.id))
    token = new_token()
    db.add(
        PendingSignIn(
            token_hash=token_hash(token),
            user_id=user.id,
            expires=clock.utcnow() + timedelta(minutes=PENDING_SIGN_IN_MINUTES),
        )
    )
    _set_cookie(response, PENDING_COOKIE, token, "/api/auth")


def pending_user(db: DbSession, token: str | None) -> User | None:
    """Return the user of an unexpired pending sign-in, or None."""
    if not token:
        return None
    pending = db.scalar(
        select(PendingSignIn).where(PendingSignIn.token_hash == token_hash(token))
    )
    if pending is None:
        return None
    if pending.expires <= clock.utcnow():
        db.delete(pending)
        db.commit()
        return None
    return db.get(User, pending.user_id)


def finish_pending(db: DbSession, token: str, response: Response) -> None:
    """Remove the pending sign-in and clear its cookie."""
    db.execute(
        delete(PendingSignIn).where(PendingSignIn.token_hash == token_hash(token))
    )
    response.delete_cookie(PENDING_COOKIE, path="/api/auth")
