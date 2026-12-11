"""CLI for securely provisioning and managing local SOC analyst accounts."""

import argparse
from datetime import datetime, timezone
from getpass import getpass
import json
import os
from pathlib import Path
import secrets
import sys
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.auth.security import (  # noqa: E402
    create_analyst_account,
    hash_password,
    normalize_username,
    validate_password_strength,
)
from app.database import SessionLocal, init_db  # noqa: E402
from app.models.analyst import AnalystUser  # noqa: E402
from app.models.audit_log import AuditLog  # noqa: E402


def _generate_strong_password(length: int = 24) -> str:
    """Generate a CSPRNG password guaranteed to satisfy strength requirements."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#$%^&*-_=+"
    all_chars = upper + lower + digits + symbols
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    chars.extend(secrets.choice(all_chars) for _ in range(max(12, length) - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _handle_reset_password(username: str) -> int:
    """Interactively reset an existing analyst password using getpass and Argon2id."""
    try:
        norm_username = normalize_username(username)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    with SessionLocal() as db:
        analyst = db.scalar(select(AnalystUser).where(AnalystUser.username == norm_username))
        if analyst is None:
            print(f"Error: Analyst account '{norm_username}' was not found.", file=sys.stderr)
            return 2

        new_password = getpass(f"Enter new password for '{norm_username}' (min 12 chars): ")
        confirm_password = getpass("Confirm new password: ")
        if new_password != confirm_password:
            print("Error: Passwords do not match.", file=sys.stderr)
            return 2

        try:
            new_hash = hash_password(new_password)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        now = datetime.now(timezone.utc)
        had_lockout = analyst.locked_until is not None or analyst.failed_login_attempts > 0
        try:
            analyst.password_hash = new_hash
            analyst.failed_login_attempts = 0
            analyst.locked_until = None
            analyst.updated_at = now
            db.add(
                AuditLog(
                    audit_id=str(uuid.uuid4()),
                    entity_type="analyst",
                    entity_id=analyst.analyst_id,
                    action="analyst_password_reset",
                    actor="auth_cli",
                    details={
                        "username": analyst.username,
                        "lockout_cleared": had_lockout,
                    },
                    created_at=now,
                )
            )
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            print(f"Error: Failed to reset password: {type(exc).__name__}", file=sys.stderr)
            return 1

        print(
            json.dumps(
                {
                    "status": "password_reset",
                    "analyst_id": analyst.analyst_id,
                    "username": analyst.username,
                    "lockout_cleared": had_lockout,
                }
            )
        )
        return 0


def main(argv: list[str] | None = None) -> int:
    """Create or verify the initial local SentinelDesk analyst account securely."""
    parser = argparse.ArgumentParser(
        description="Provision local SentinelDesk analyst accounts without hardcoded passwords."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_cmd = subparsers.add_parser(
        "create-analyst",
        help="Create a local analyst account (optionally only when no analyst exists yet).",
    )
    create_cmd.add_argument("--username", required=True, help="Analyst username (3-64 chars).")
    create_cmd.add_argument("--email", default=None, help="Optional unique email address.")
    create_cmd.add_argument("--display-name", default=None, help="Optional display name.")
    create_cmd.add_argument(
        "--role",
        choices=["analyst", "admin"],
        default="admin",
        help="Analyst role (default: admin).",
    )
    create_cmd.add_argument(
        "--password-env",
        default=None,
        help="Read password from this environment variable (if set and non-empty).",
    )
    create_cmd.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin.",
    )
    create_cmd.add_argument(
        "--generate-if-missing",
        action="store_true",
        help="Generate a strong random one-time password when no password is provided non-interactively.",
    )
    create_cmd.add_argument(
        "--if-no-analysts",
        action="store_true",
        help="Skip creation cleanly if any analyst account already exists in the database.",
    )

    count_cmd = subparsers.add_parser(
        "count",
        help="Print the number of persisted analyst accounts as JSON.",
    )
    _ = count_cmd

    reset_cmd = subparsers.add_parser(
        "reset-password",
        help="Securely reset an existing analyst's password and clear any login lockout.",
    )
    reset_cmd.add_argument(
        "username",
        nargs="?",
        default=None,
        help="Existing analyst username.",
    )
    reset_cmd.add_argument(
        "--username",
        dest="username_flag",
        default=None,
        help="Existing analyst username.",
    )

    args = parser.parse_args(argv)
    init_db()

    if args.command == "count":
        with SessionLocal() as db:
            total = int(db.scalar(select(func.count()).select_from(AnalystUser)) or 0)
        print(json.dumps({"analyst_count": total}))
        return 0

    if args.command == "reset-password":
        target_username = args.username_flag or args.username
        if not target_username:
            parser.error("reset-password requires a username (positional or --username).")
        return _handle_reset_password(target_username)

    with SessionLocal() as db:
        existing_count = int(db.scalar(select(func.count()).select_from(AnalystUser)) or 0)
        if args.if_no_analysts and existing_count > 0:
            print(
                json.dumps(
                    {
                        "status": "skipped",
                        "reason": "Analyst account(s) already initialized.",
                        "analyst_count": existing_count,
                    }
                )
            )
            return 0

        try:
            norm_username = normalize_username(args.username)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        existing_user = db.scalar(
            select(AnalystUser).where(AnalystUser.username == norm_username)
        )
        if existing_user is not None:
            print(
                json.dumps(
                    {
                        "status": "exists",
                        "username": existing_user.username,
                        "role": existing_user.role,
                    }
                )
            )
            return 0

        password: str | None = None
        generated_password = False

        if args.password_env:
            env_val = os.environ.get(args.password_env, "")
            if env_val:
                password = env_val
        if password is None and args.password_stdin:
            password = sys.stdin.read().rstrip("\r\n")
        if password is None and sys.stdin.isatty() and not args.generate_if_missing:
            p1 = getpass(f"Enter password for '{norm_username}' (min 12 chars): ")
            p2 = getpass("Confirm password: ")
            if p1 != p2:
                print("Error: Passwords do not match.", file=sys.stderr)
                return 2
            password = p1
        if password is None and args.generate_if_missing:
            # Generate 24-char high-entropy CSPRNG password; never persisted in plaintext.
            password = _generate_strong_password(24)
            generated_password = True

        if not password:
            print(
                "Error: No password supplied. Use interactive prompt, --password-stdin, "
                "--password-env, or --generate-if-missing.",
                file=sys.stderr,
            )
            return 2

        try:
            validate_password_strength(password)
            analyst = create_analyst_account(
                db,
                username=norm_username,
                password=password,
                display_name=args.display_name or norm_username,
                email=args.email,
                role=args.role,
                actor="setup_cli",
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        output: dict[str, object] = {
            "status": "created",
            "analyst_id": analyst.analyst_id,
            "username": analyst.username,
            "role": analyst.role,
        }
        if generated_password:
            output["generated_one_time_password"] = password
        print(json.dumps(output))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
