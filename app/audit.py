"""Account event records and failed-attempt limits."""

from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import clock
from app.config import ATTEMPT_LIMIT, ATTEMPT_WINDOW_MINUTES
from app.models import AccountEvent, FailedAttempt


def record_event(
    db: Session, actor: str, action: str, target: str | None = None
) -> None:
    """Record who did what and when (committed with the caller's transaction)."""
    db.add(AccountEvent(actor=actor, action=action, target=target, at=clock.utcnow()))


def is_blocked(db: Session, kind: str, key: str) -> bool:
    """Return True when the key has reached the failed-attempt limit."""
    since = clock.utcnow() - timedelta(minutes=ATTEMPT_WINDOW_MINUTES)
    count = db.scalar(
        select(func.count())
        .select_from(FailedAttempt)
        .where(
            FailedAttempt.kind == kind,
            FailedAttempt.key == key,
            FailedAttempt.at > since,
        )
    )
    return (count or 0) >= ATTEMPT_LIMIT


def record_failure(db: Session, kind: str, key: str) -> None:
    """Count a failed attempt and drop counts older than the window."""
    now = clock.utcnow()
    cutoff = now - timedelta(minutes=ATTEMPT_WINDOW_MINUTES)
    db.execute(delete(FailedAttempt).where(FailedAttempt.at <= cutoff))
    db.add(FailedAttempt(kind=kind, key=key, at=now))
