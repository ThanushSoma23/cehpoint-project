"""Baseline automated tests for the SentinelDesk backend foundation."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import database as database_module  # noqa: E402
from app.config import (  # noqa: E402
    BASE_DIR,
    DEFAULT_DATABASE_PATH,
    Settings,
    resolve_database_url,
)
from app.database import create_db_engine  # noqa: E402
from app.main import app  # noqa: E402


def test_health_endpoint() -> None:
    """GET /health should return HTTP 200 and expected SentinelDesk metadata."""
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "SentinelDesk",
        "version": "0.1.0",
    }


def test_settings_defaults_and_env_override(monkeypatch) -> None:
    """Settings should resolve repo-root defaults and honor environment overrides."""
    for env_key in ("APP_NAME", "APP_VERSION", "ENVIRONMENT", "DATABASE_URL", "CORS_ORIGINS"):
        monkeypatch.delenv(env_key, raising=False)

    assert BASE_DIR.is_dir()
    assert (BASE_DIR / "backend" / "app" / "config.py").is_file()
    assert DEFAULT_DATABASE_PATH == BASE_DIR / "data" / "sentineldesk.db"

    default_settings = Settings(_env_file=None)
    assert default_settings.app_name == "SentinelDesk"
    assert default_settings.app_version == "0.1.0"
    assert default_settings.environment == "development"
    assert default_settings.database_url == f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
    assert default_settings.cors_origins == ["http://localhost:5173"]

    monkeypatch.setenv("APP_NAME", "SentinelDesk-Test")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    overridden = Settings(_env_file=None)
    assert overridden.app_name == "SentinelDesk-Test"
    assert overridden.database_url == "sqlite:///:memory:"


def test_database_connection_file_sqlite_creates_parent_dir(tmp_path: Path) -> None:
    """File-backed SQLite engine should create missing parent dirs and enable FK pragma."""
    db_file = tmp_path / "nested" / "sub" / "test_sentineldesk.db"
    assert not db_file.parent.exists()

    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        assert db_file.parent.is_dir()
        with test_engine.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar() == 1
            assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
    finally:
        test_engine.dispose()


def test_database_connection_in_memory_sqlite() -> None:
    """In-memory SQLite engine should connect, execute SELECT 1, and enable FK pragma."""
    test_engine = create_db_engine("sqlite:///:memory:")
    try:
        with test_engine.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar() == 1
            assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert not Path(":memory:").exists()
    finally:
        test_engine.dispose()


def test_get_db_yields_session_and_closes(monkeypatch) -> None:
    """get_db() should yield an active SQLAlchemy Session and close it on teardown."""
    test_engine = create_db_engine("sqlite:///:memory:")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(database_module, "SessionLocal", TestSessionLocal)

    db_gen = database_module.get_db()
    session = next(db_gen)
    closed = False
    original_close = session.close

    def tracked_close() -> None:
        nonlocal closed
        closed = True
        original_close()

    monkeypatch.setattr(session, "close", tracked_close)

    try:
        assert isinstance(session, Session)
        assert session.execute(text("SELECT 1")).scalar() == 1
        assert closed is False
    finally:
        db_gen.close()
        test_engine.dispose()

    assert closed is True


def test_relative_sqlite_url_resolves_consistently_across_cwds(monkeypatch) -> None:
    """Relative SQLite URLs should resolve identically from repo root and backend/."""
    expected = f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"

    for relative_url in (
        "sqlite:///./data/sentineldesk.db",
        "sqlite:///data/sentineldesk.db",
    ):
        monkeypatch.setenv("DATABASE_URL", relative_url)

        monkeypatch.chdir(BASE_DIR)
        from_repo_root = Settings(_env_file=None).database_url

        monkeypatch.chdir(BACKEND_DIR)
        from_backend_dir = Settings(_env_file=None).database_url

        assert from_repo_root == expected
        assert from_backend_dir == expected


def test_absolute_memory_and_postgres_urls_preserved(monkeypatch) -> None:
    """Absolute SQLite, in-memory SQLite, and PostgreSQL URLs must remain unchanged."""
    preserved_urls = [
        "sqlite:///C:/temp/sentineldesk.db",
        "sqlite:////var/lib/sentineldesk/sentineldesk.db",
        "sqlite:///:memory:",
        "sqlite://",
        "sqlite:///file::memory:?cache=shared",
        "postgresql://user:secret@localhost:5432/sentineldesk",
        "postgresql+psycopg://user:secret@db.internal:5432/sentineldesk",
    ]

    for url in preserved_urls:
        assert resolve_database_url(url) == url
        monkeypatch.setenv("DATABASE_URL", url)
        assert Settings(_env_file=None).database_url == url

