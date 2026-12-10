"""Analyst authentication endpoints under /api/v1/auth."""

from datetime import datetime, timezone
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.auth.security import (
    AuthenticatedAnalystContext,
    authenticate_analyst,
    get_auth_context,
    hash_password,
    verify_password,
)
from app.config import settings
from app.database import get_db
from app.models.analyst import AnalystSession
from app.models.audit_log import AuditLog
from app.schemas.auth import (
    AnalystProfile,
    AuthStatusResponse,
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def _to_profile(analyst) -> AnalystProfile:
    return AnalystProfile(
        analyst_id=analyst.analyst_id,
        username=analyst.username,
        display_name=analyst.display_name,
        role=analyst.role,
        last_login_at=analyst.last_login_at,
    )


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=settings.auth_session_cookie_name,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.auth_cookie_secure,
        max_age=settings.auth_session_ttl_minutes * 60,
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.auth_session_cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.auth_cookie_secure,
    )


@router.post("/login", response_model=LoginResponse)
def login_endpoint(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> LoginResponse:
    """Authenticate an analyst with username/password and set an HttpOnly session cookie."""
    client_ip = request.client.host if request.client else None
    analyst, session_row, token = authenticate_analyst(
        db,
        username=payload.username,
        password=payload.password,
        client_ip=client_ip,
    )
    _set_session_cookie(response, token)
    response.headers["Cache-Control"] = "no-store"
    return LoginResponse(
        authenticated=True,
        analyst=_to_profile(analyst),
        expires_at=session_row.expires_at,
    )


@router.get("/me", response_model=AuthStatusResponse)
def auth_me_endpoint(
    response: Response,
    context: AuthenticatedAnalystContext = Depends(get_auth_context),
) -> AuthStatusResponse:
    """Return the currently authenticated analyst profile."""
    response.headers["Cache-Control"] = "no-store"
    return AuthStatusResponse(
        authenticated=True,
        analyst=_to_profile(context.analyst),
        expires_at=context.session.expires_at,
    )


@router.post("/logout", response_model=LogoutResponse)
def logout_endpoint(
    response: Response,
    context: AuthenticatedAnalystContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    """Revoke the active analyst session and clear the session cookie."""
    now = datetime.now(timezone.utc)
    context.session.revoked_at = now
    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="analyst",
            entity_id=context.analyst.analyst_id,
            action="logout",
            actor=context.analyst.username,
            details={"session_id": context.session.session_id},
            created_at=now,
        )
    )
    db.commit()
    _clear_session_cookie(response)
    response.headers["Cache-Control"] = "no-store"
    return LogoutResponse(authenticated=False, message="Signed out successfully.")


@router.post("/change-password", response_model=LogoutResponse)
def change_password_endpoint(
    payload: ChangePasswordRequest,
    response: Response,
    context: AuthenticatedAnalystContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    """Rotate the authenticated analyst's password and revoke all active sessions."""
    analyst = context.analyst
    if not verify_password(payload.current_password, analyst.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from the current password.",
        )

    now = datetime.now(timezone.utc)
    analyst.password_hash = hash_password(payload.new_password)
    analyst.updated_at = now

    # Revoke all active sessions for this analyst to force clean re-authentication.
    db.execute(
        update(AnalystSession)
        .where(
            AnalystSession.analyst_id == analyst.analyst_id,
            AnalystSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="analyst",
            entity_id=analyst.analyst_id,
            action="password_changed",
            actor=analyst.username,
            details={"session_id": context.session.session_id},
            created_at=now,
        )
    )
    db.commit()
    _clear_session_cookie(response)
    response.headers["Cache-Control"] = "no-store"
    return LogoutResponse(
        authenticated=False,
        message="Password updated. Please sign in again with your new password.",
    )
