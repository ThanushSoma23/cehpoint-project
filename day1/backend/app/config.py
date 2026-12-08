"""Application configuration settings for SentinelDesk."""

from pathlib import Path
from urllib.parse import urlencode

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

# Resolve project root (day1/) independently of the current working directory.
BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE_PATH = BASE_DIR / "data" / "sentineldesk.db"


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

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("database_url", mode="after")
    @classmethod
    def _resolve_relative_sqlite_url(cls, value: str) -> str:
        return resolve_database_url(value)


settings = Settings()
