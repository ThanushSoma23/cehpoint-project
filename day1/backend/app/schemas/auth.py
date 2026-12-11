"""Pydantic schemas for analyst authentication and session endpoints."""

from datetime import datetime
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.auth.security import normalize_email, normalize_full_name, validate_password_strength

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$")


class LoginRequest(BaseModel):
    """Credentials (username or email + password) submitted to establish an authenticated session."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "@" in cleaned:
            if not _EMAIL_RE.match(cleaned) or len(cleaned) > 254:
                raise ValueError("Enter a valid email address or username.")
            return cleaned
        if not _USERNAME_RE.match(cleaned):
            raise ValueError("Username must be 3-64 characters using letters, digits, '.', '_', or '-'.")
        return cleaned


class AnalystProfile(BaseModel):
    """Safe public representation of an authenticated analyst (never includes secrets)."""

    analyst_id: str
    username: str
    email: str | None = None
    display_name: str
    role: str
    last_login_at: datetime | None = None


class RegisterRequest(BaseModel):
    """Self-service team member registration payload (never accepts client-supplied roles)."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(..., min_length=2, max_length=128)
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=12, max_length=128)
    confirm_password: str = Field(..., min_length=12, max_length=128)

    @field_validator("full_name")
    @classmethod
    def _validate_full_name(cls, value: str) -> str:
        return normalize_full_name(value)

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        return normalize_email(value)

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        validate_password_strength(value)
        return value

    @model_validator(mode="after")
    def _validate_passwords_match(self) -> "RegisterRequest":
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        return self


class RegisterResponse(BaseModel):
    """Response returned upon successful self-service account registration."""

    registered: bool = True
    authenticated: bool = False
    analyst: AnalystProfile
    message: str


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
        validate_password_strength(value)
        return value
