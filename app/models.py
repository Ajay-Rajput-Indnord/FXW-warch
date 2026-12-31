"""Database tables for accounts, sessions, throttling and account events."""

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

ROLE_FINANCE_USER = "finance_user"
ROLE_OWNER = "owner"
ROLE_OPERATIONS_ADMIN = "operations_admin"
ROLES = (ROLE_FINANCE_USER, ROLE_OWNER, ROLE_OPERATIONS_ADMIN)


class Base(DeclarativeBase):
    """Base class for all tables."""


class Company(Base):
    """An exporter company."""

    __tablename__ = "company"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)


class User(Base):
    """A user account; holds only what sign-in and alerts need."""

    __tablename__ = "user_account"
    __table_args__ = (
        CheckConstraint(
            "role IN ('finance_user', 'owner', 'operations_admin')", name="ck_role"
        ),
        CheckConstraint(
            "(role = 'operations_admin' AND company_id IS NULL) OR "
            "(role <> 'operations_admin' AND company_id IS NOT NULL)",
            name="ck_company_for_exporter_roles",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254))
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    role: Mapped[str] = mapped_column(String(20))
    company_id: Mapped[int | None] = mapped_column(
        ForeignKey("company.id"), nullable=True
    )
    # Operations admins only: encrypted authenticator key and its state.
    totp_secret_enc: Mapped[str | None] = mapped_column(String(255), nullable=True)
    totp_confirmed: Mapped[bool] = mapped_column(default=False)
    totp_last_step: Mapped[int | None] = mapped_column(Integer, nullable=True)


Index("uq_user_account_email_lower", func.lower(User.email), unique=True)


class Session(Base):
    """A server-side session; only the hash of the token is stored."""

    __tablename__ = "user_session"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("user_account.id"), index=True)
    last_used: Mapped[datetime] = mapped_column(DateTime)
    ended: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class PendingSignIn(Base):
    """A correct password waiting for its second factor."""

    __tablename__ = "pending_sign_in"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("user_account.id"), index=True)
    expires: Mapped[datetime] = mapped_column(DateTime)


class FailedAttempt(Base):
    """A failed password or code, used to limit attempts."""

    __tablename__ = "failed_attempt"
    __table_args__ = (Index("ix_failed_attempt_lookup", "kind", "key", "at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    key: Mapped[str] = mapped_column(String(254))
    at: Mapped[datetime] = mapped_column(DateTime)


class AccountEvent(Base):
    """Who did what and when."""

    __tablename__ = "account_event"

    id: Mapped[int] = mapped_column(primary_key=True)
    actor: Mapped[str] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(48))
    target: Mapped[str | None] = mapped_column(String(254), nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime)
