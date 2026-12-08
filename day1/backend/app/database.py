"""SQLAlchemy database engine and session management."""

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import is_in_memory_sqlite_url, resolve_database_url, settings


def _is_sqlite_url(database_url: str) -> bool:
    """Return True when the SQLAlchemy URL targets SQLite."""
    return make_url(database_url).get_backend_name() == "sqlite"


def _ensure_sqlite_directory(database_url: str) -> None:
    """Create the parent directory for file-backed SQLite databases."""
    if not _is_sqlite_url(database_url) or is_in_memory_sqlite_url(database_url):
        return

    db_path = make_url(database_url).database
    if db_path:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(database_url: str) -> Engine:
    """Create a configured SQLAlchemy engine for the given database URL."""
    resolved_url = resolve_database_url(database_url)
    is_sqlite = _is_sqlite_url(resolved_url)
    connect_args = {"check_same_thread": False} if is_sqlite else {}

    if is_sqlite:
        _ensure_sqlite_directory(resolved_url)

    db_engine = create_engine(resolved_url, connect_args=connect_args)

    if is_sqlite:
        is_memory = is_in_memory_sqlite_url(resolved_url)

        @event.listens_for(db_engine, "connect")
        def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            if not is_memory:
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return db_engine


engine = create_db_engine(settings.database_url)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    """Base declarative class for SQLAlchemy ORM models."""


def get_db() -> Generator[Session, None, None]:
    """Yield a database session and ensure it is closed after use."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db(target_engine: Engine = engine) -> None:
    """Import ORM models and create any missing database tables."""
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=target_engine)
