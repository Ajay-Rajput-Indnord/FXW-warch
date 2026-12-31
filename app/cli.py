"""Deployment commands: reset-second-factor EMAIL and rotate-keys."""

import argparse
import sys

from sqlalchemy import func, select

from app import audit, sessions
from app.config import load_settings
from app.db import make_sessionmaker
from app.models import ROLE_OPERATIONS_ADMIN, User
from app.security import decrypt_secret, encrypt_secret, needs_rotation

ACTOR = "deployment-command"


def reset_second_factor(db_factory, email: str) -> bool:
    """Reset an admin's authenticator and end their sessions; False if not found."""
    with db_factory() as db:
        user = db.scalar(
            select(User).where(
                func.lower(User.email) == email.lower(),
                User.role == ROLE_OPERATIONS_ADMIN,
            )
        )
        if user is None:
            return False
        user.totp_secret_enc = None
        user.totp_confirmed = False
        user.totp_last_step = None
        sessions.end_user_sessions(db, user.id)
        audit.record_event(db, ACTOR, "second_factor_reset", target=user.email)
        db.commit()
        return True


def rotate_keys(db_factory, keys) -> int:
    """Re-encrypt stored authenticator keys under the newest key; return the count."""
    count = 0
    with db_factory() as db:
        for user in db.scalars(select(User).where(User.totp_secret_enc.is_not(None))):
            if needs_rotation(keys, user.totp_secret_enc):
                plain = decrypt_secret(keys, user.totp_secret_enc)
                user.totp_secret_enc = encrypt_secret(keys, plain)
                audit.record_event(db, ACTOR, "keys_rotated", target=user.email)
                count += 1
        db.commit()
    return count


def main(argv: list[str] | None = None) -> int:
    """Run the deployment command line."""
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    reset = sub.add_parser("reset-second-factor")
    reset.add_argument("email")
    sub.add_parser("rotate-keys")
    args = parser.parse_args(argv)
    settings = load_settings()
    factory = make_sessionmaker(settings.database_url)
    if args.command == "rotate-keys":
        print(f"Re-encrypted {rotate_keys(factory, settings.secret_keys)} keys")
        return 0
    if not reset_second_factor(factory, args.email):
        print("No operations admin with that email", file=sys.stderr)
        return 1
    print("Second factor reset; the next sign-in asks for set-up")
    return 0


if __name__ == "__main__":
    sys.exit(main())
