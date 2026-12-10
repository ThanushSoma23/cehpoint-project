"""Password hashing, JWT session issuance/revocation, and FastAPI auth dependencies."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
import jwt
from jwt import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models.analyst import AnalystSession, AnalystUser
from app.models.audit_log import AuditLog

_PASSWORD_HASHER = PasswordHasher()
_DUMMY_HASH = _PASSWORD_HASHER.hash("sentineldesk-constant-time-dummy-password")
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")
_VALID_ROLES = frozenset({"analyst", "admin"})


@dataclass(frozen=True)
class AuthenticatedAnalystContext:
    """Verified analyst identity and active session metadata for the current request."""

    analyst: AnalystUser
    session: AnalystSession


def normalize_username(username: str) -> str:
    """Validate and normalize an analyst username to lowercase."""
    cleaned = username.strip().lower()
    if not _USERNAME_RE.match(cleaned):
        raise ValueError(
            "Username must be 3-64 characters and contain only letters, digits, '.', '_', or '-'."
        )
    return cleaned


def validate_password_strength(password: str) -> None:
    """Enforce minimum password length and non-blank requirements."""
    if not isinstance(password, str) or len(password) < 12 or not password.strip():
        raise ValueError("Password must be at least 12 non-whitespace characters.")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters.")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    validate_password_strength(password)
    return _PASSWORD_HASHER.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    if not plain_password or not password_hash:
        return False
    try:
        return bool(_PASSWORD_HASHER.verify(password_hash, plain_password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def create_analyst_account(
    db: Session,
    *,
    username: str,
    password: str,
    display_name: str | None = None,
    role: str = "analyst",
    actor: str = "system_cli",
) -> AnalystUser:
    """Create a new local analyst account with an Argon2id password hash."""
    norm_username = normalize_username(username)
    norm_role = role.strip().lower()
    if norm_role not in _VALID_ROLES:
        raise ValueError(f"Unsupported role '{role}'. Must be one of {sorted(_VALID_ROLES)}.")

    existing = db.scalar(select(AnalystUser).where(AnalystUser.username == norm_username))
    if existing is not None:
        raise ValueError(f"Analyst account '{norm_username}' already exists.")

    now = datetime.now(timezone.utc)
    analyst = AnalystUser(
        analyst_id=str(uuid.uuid4()),
        username=norm_username,
        display_name=(display_name or norm_username).strip(),
        password_hash=hash_password(password),
        role=norm_role,
        is_active=True,
        failed_login_attempts=0,
        locked_until=None,
        created_at=now,
        updated_at=now,
    )
    db.add(analyst)
    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="analyst",
            entity_id=analyst.analyst_id,
            action="analyst_created",
            actor=actor,
            details={"username": analyst.username, "role": analyst.role},
            created_at=now,
        )
    )
    db.commit()
    db.refresh(analyst)
    return analyst


def authenticate_analyst(
    db: Session,
    *,
    username: str,
    password: str,
    client_ip: str | None = None,
) -> tuple[AnalystUser, AnalystSession, str]:
    """Verify analyst credentials, handle lockouts safely, and issue a tracked JWT session."""
    norm_username = username.strip().lower()
    now = datetime.now(timezone.utc)
    analyst = db.scalar(select(AnalystUser).where(AnalystUser.username == norm_username))

    if analyst is None:
        # Constant-time mitigation: always run Argon2 verification even when user is absent.
        verify_password(password, _DUMMY_HASH)
        db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="auth",
                entity_id=norm_username or "unknown",
                action="login_failed",
                actor=norm_username or "anonymous",
                details={"reason": "invalid_credentials", "client_ip": client_ip},
                created_at=now,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not analyst.is_active:
        verify_password(password, _DUMMY_HASH)
        db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="analyst",
                entity_id=analyst.analyst_id,
                action="login_failed",
                actor=analyst.username,
                details={"reason": "account_disabled", "client_ip": client_ip},
                created_at=now,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if analyst.locked_until is not None and analyst.locked_until > now:
        db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="analyst",
                entity_id=analyst.analyst_id,
                action="login_blocked_locked",
                actor=analyst.username,
                details={"locked_until": analyst.locked_until.isoformat(), "client_ip": client_ip},
                created_at=now,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
        )

    if not verify_password(password, analyst.password_hash):
        analyst.failed_login_attempts += 1
        action = "login_failed"
        details: dict[str, object] = {
            "reason": "invalid_credentials",
            "failed_attempts": analyst.failed_login_attempts,
            "client_ip": client_ip,
        }
        if analyst.failed_login_attempts >= settings.auth_max_failed_attempts:
            analyst.locked_until = now + timedelta(minutes=settings.auth_lockout_minutes)
            action = "account_locked"
            details["locked_until"] = analyst.locked_until.isoformat()
        analyst.updated_at = now
        db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="analyst",
                entity_id=analyst.analyst_id,
                action=action,
                actor=analyst.username,
                details=details,
                created_at=now,
            )
        )
        db.commit()
        if action == "account_locked":
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again later.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Successful authentication: reset lockout counters, create session, rehash if needed.
    if _PASSWORD_HASHER.check_needs_rehash(analyst.password_hash):
        analyst.password_hash = _PASSWORD_HASHER.hash(password)
    analyst.failed_login_attempts = 0
    analyst.locked_until = None
    analyst.last_login_at = now
    analyst.updated_at = now

    session_id = str(uuid.uuid4())
    expires_at = now + timedelta(minutes=settings.auth_session_ttl_minutes)
    session_row = AnalystSession(
        session_id=session_id,
        analyst_id=analyst.analyst_id,
        expires_at=expires_at,
        revoked_at=None,
        created_at=now,
    )
    db.add(session_row)
    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="analyst",
            entity_id=analyst.analyst_id,
            action="login_success",
            actor=analyst.username,
            details={"session_id": session_id, "client_ip": client_ip},
            created_at=now,
        )
    )
    db.commit()

    token = encode_session_token(analyst=analyst, session=session_row, issued_at=now)
    return analyst, session_row, token


def encode_session_token(
    *,
    analyst: AnalystUser,
    session: AnalystSession,
    issued_at: datetime | None = None,
) -> str:
    """Sign a compact HS256 JWT bound to a persisted AnalystSession row."""
    now = issued_at or datetime.now(timezone.utc)
    payload = {
        "sub": analyst.analyst_id,
        "username": analyst.username,
        "role": analyst.role,
        "jti": session.session_id,
        "iat": int(now.timestamp()),
        "exp": int(session.expires_at.timestamp()),
    }
    return jwt.encode(payload, settings.resolve_signing_secret(), algorithm="HS256")


def extract_session_token(request: Request) -> str | None:
    """Read session token from HttpOnly cookie or Authorization Bearer header."""
    cookie_token = request.cookies.get(settings.auth_session_cookie_name)
    if cookie_token and cookie_token.strip():
        return cookie_token.strip()

    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        bearer = auth_header[7:].strip()
        if bearer:
            return bearer
    return None


def resolve_authenticated_context(request: Request, db: Session) -> AuthenticatedAnalystContext:
    """Validate JWT signature, expiration, active DB session, and active analyst account."""
    token = extract_session_token(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = jwt.decode(
            token,
            settings.resolve_signing_secret(),
            algorithms=["HS256"],
            options={"require": ["sub", "jti", "exp"]},
        )
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    analyst_id = claims.get("sub")
    session_id = claims.get("jti")
    if not isinstance(analyst_id, str) or not isinstance(session_id, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = datetime.now(timezone.utc)
    session_row = db.scalar(
        select(AnalystSession).where(
            AnalystSession.session_id == session_id,
            AnalystSession.analyst_id == analyst_id,
        )
    )
    if session_row is None or session_row.revoked_at is not None or session_row.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    analyst = db.scalar(select(AnalystUser).where(AnalystUser.analyst_id == analyst_id))
    if analyst is None or not analyst.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Analyst account is inactive or unavailable.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedAnalystContext(analyst=analyst, session=session_row)


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthenticatedAnalystContext:
    """FastAPI dependency returning the verified analyst and active session."""
    return resolve_authenticated_context(request, db)


def get_current_analyst(
    context: AuthenticatedAnalystContext = Depends(get_auth_context),
) -> AnalystUser:
    """FastAPI dependency returning the authenticated AnalystUser."""
    return context.analyst


def require_admin(
    current_analyst: AnalystUser = Depends(get_current_analyst),
) -> AnalystUser:
    """FastAPI dependency restricting administrative endpoints to admin analysts."""
    if current_analyst.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required for this operation.",
        )
    return current_analyst
