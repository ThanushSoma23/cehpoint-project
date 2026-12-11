"""Application configuration settings for SentinelDesk."""

import ipaddress
from pathlib import Path
import secrets
from urllib.parse import urlencode, urlparse

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

# Resolve project root (day1/) independently of the current working directory.
BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE_PATH = BASE_DIR / "data" / "sentineldesk.db"

_LOCAL_OLLAMA_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "ollama", "host.docker.internal"})
_INSECURE_SECRET_PLACEHOLDERS = frozenset(
    {"", "changeme", "change-me", "replace-me", "secret", "dev-secret", "insecure"}
)


def is_in_memory_sqlite_url(database_url: str) -> bool:
    """Return True when the SQLAlchemy URL targets an in-memory SQLite database."""
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        return False

    db_path = url.database
    if not db_path or db_path == ":memory:" or db_path.startswith("file::memory:"):
        return True
    return url.query.get("mode") == "memory"


def resolve_database_url(database_url: str, base_dir: Path = BASE_DIR) -> str:
    """Resolve relative file-backed SQLite URLs against base_dir."""
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite" or is_in_memory_sqlite_url(database_url):
        return database_url

    db_path = url.database
    assert db_path is not None
    if Path(db_path).is_absolute() or db_path.startswith("/"):
        return database_url

    resolved_path = (base_dir / db_path).resolve()
    resolved_url = f"{url.drivername}:///{resolved_path.as_posix()}"
    if url.query:
        resolved_url = f"{resolved_url}?{urlencode(url.query, doseq=True)}"
    return resolved_url


def is_local_ollama_url(url_value: str) -> bool:
    """Return True when the URL targets a local or private Docker Ollama endpoint."""
    parsed = urlparse(url_value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in _LOCAL_OLLAMA_HOSTS:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_loopback
    except ValueError:
        return False


class Settings(BaseSettings):
    """Core runtime configuration loaded from environment variables."""

    app_name: str = "SentinelDesk"
    app_version: str = "0.1.0"
    environment: str = "development"
    database_url: str = f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
    cors_origins: list[str] = ["http://localhost:5173"]

    # Day 2: Local Ollama + LangGraph SOC triage agent settings
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:1.5b"
    agent_model_timeout_seconds: float = 60.0
    agent_tool_timeout_seconds: float = 5.0
    agent_max_tool_calls: int = 6
    reputation_data_dir: Path = BASE_DIR / "data" / "reputation"
    allow_external_llm: bool = False

    # Day 4: Analyst authentication & local-first security settings
    auth_secret_key: str | None = None
    auth_session_cookie_name: str = "sentineldesk_session"
    auth_session_ttl_minutes: int = Field(default=480, ge=5, le=10080)
    auth_cookie_secure: bool = False
    auth_max_failed_attempts: int = Field(default=5, ge=3, le=20)
    auth_lockout_minutes: int = Field(default=5, ge=1, le=120)
    allow_self_registration: bool = True
    registration_allowed_email_domains: list[str] = Field(default_factory=list)

    model_config = SettingsConfigDict(
        env_file=(BASE_DIR.parent / ".env", BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("registration_allowed_email_domains", mode="before")
    @classmethod
    def _parse_allowed_email_domains(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                import json

                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    return [str(item).strip().lower().lstrip("@") for item in parsed if str(item).strip()]
            return [part.strip().lower().lstrip("@") for part in stripped.split(",") if part.strip()]
        if isinstance(value, list):
            return [str(item).strip().lower().lstrip("@") for item in value if str(item).strip()]
        raise ValueError("REGISTRATION_ALLOWED_EMAIL_DOMAINS must be a list or comma-separated domains.")

    @field_validator("database_url", mode="after")
    @classmethod
    def _resolve_relative_sqlite_url(cls, value: str) -> str:
        return resolve_database_url(value)

    @field_validator("ollama_base_url", mode="after")
    @classmethod
    def _enforce_local_ollama_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not is_local_ollama_url(cleaned):
            raise ValueError(
                "OLLAMA_BASE_URL must point to a local host (127.0.0.1, localhost, ::1, host.docker.internal, or internal 'ollama' service)."
            )
        return cleaned

    def resolve_signing_secret(self) -> str:
        """Return configured signing secret, or fail closed in production if weak/missing."""
        raw = (self.auth_secret_key or "").strip()
        is_prod = self.environment.strip().lower() == "production"
        if raw.lower() in _INSECURE_SECRET_PLACEHOLDERS or len(raw) < 32:
            if is_prod:
                raise RuntimeError(
                    "AUTH_SECRET_KEY must be set to a random secret of at least 32 characters in production."
                )
            if not hasattr(self, "_ephemeral_dev_secret"):
                object.__setattr__(self, "_ephemeral_dev_secret", secrets.token_urlsafe(48))
            return getattr(self, "_ephemeral_dev_secret")
        return raw


settings = Settings()
