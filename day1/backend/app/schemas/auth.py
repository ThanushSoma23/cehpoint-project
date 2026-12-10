"""Pydantic schemas for analyst authentication and session endpoints."""

from datetime import datetime
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")


class LoginRequest(BaseModel):
    """Credentials submitted by an analyst to establish an authenticated session."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _USERNAME_RE.match(cleaned):
            raise ValueError("Username must be 3-64 characters using letters, digits, '.', '_', or '-'.")
        return cleaned


class AnalystProfile(BaseModel):
    """Safe public representation of an authenticated analyst (never includes secrets)."""

    analyst_id: str
    username: str
    display_name: str
    role: str
    last_login_at: datetime | None = None


class LoginResponse(BaseModel):
    """Response returned upon successful analyst login."""

    authenticated: bool
    analyst: AnalystProfile
    expires_at: datetime


class AuthStatusResponse(BaseModel):
    """Current authenticated session status."""

    authenticated: bool
    analyst: AnalystProfile
    expires_at: datetime


class LogoutResponse(BaseModel):
    """Response returned after revoking the active analyst session."""

    authenticated: bool = False
    message: str


class ChangePasswordRequest(BaseModel):
    """Authenticated analyst password rotation request."""

    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def _validate_new_password(cls, value: str) -> str:
        if not value.strip() or len(value) < 12:
            raise ValueError("New password must be at least 12 characters.")
        return value
