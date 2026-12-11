"""SQLAlchemy database engine and session management."""

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect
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


def _normalize_driver_url(database_url: str) -> str:
    """Map plain postgresql:// URLs to psycopg v3 driver when psycopg2 is absent."""
    url = make_url(database_url)
    if url.drivername == "postgresql":
        return url.set(drivername="postgresql+psycopg").render_as_string(hide_password=False)
    return database_url


def create_db_engine(database_url: str) -> Engine:
    """Create a configured SQLAlchemy engine for the given database URL."""
    resolved_url = _normalize_driver_url(resolve_database_url(database_url))
    is_sqlite = _is_sqlite_url(resolved_url)
    connect_args = {"check_same_thread": False} if is_sqlite else {}

    if is_sqlite:
        _ensure_sqlite_directory(resolved_url)

    engine_kwargs: dict[str, object] = {"connect_args": connect_args}
    if not is_sqlite:
        engine_kwargs["pool_pre_ping"] = True

    db_engine = create_engine(resolved_url, **engine_kwargs)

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


def _migrate_sqlite_cases_table(target_engine: Engine) -> None:
    """Safely add Day 3 case-management columns and indexes to existing SQLite databases."""
    if target_engine.dialect.name != "sqlite":
        return

    with target_engine.begin() as conn:
        table_exists = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='cases'"
        ).scalar()
        if not table_exists:
            return

        existing_cols = {
            row[1] for row in conn.exec_driver_sql("PRAGMA table_info(cases)").fetchall()
        }

        column_ddls: list[tuple[str, str]] = [
            ("ai_verdict", "VARCHAR(32)"),
            ("ai_severity", "VARCHAR(32)"),
            ("ai_confidence", "FLOAT"),
            ("ai_summary", "TEXT"),
            ("analyst_verdict", "VARCHAR(32)"),
            ("decision_status", "VARCHAR(32) NOT NULL DEFAULT 'pending_review'"),
            ("decision_actor", "VARCHAR(64)"),
            ("decision_reason", "TEXT"),
            ("decided_at", "DATETIME"),
            ("assigned_analyst", "VARCHAR(64)"),
            ("closed_at", "DATETIME"),
            ("closed_by", "VARCHAR(64)"),
            ("closure_reason", "VARCHAR(128)"),
            ("closing_notes", "TEXT"),
            ("closure_history", "JSON NOT NULL DEFAULT '[]'"),
            ("latest_activity_at", "DATETIME"),
        ]

        added_cols: set[str] = set()
        for col_name, col_type in column_ddls:
            if col_name not in existing_cols:
                conn.exec_driver_sql(f"ALTER TABLE cases ADD COLUMN {col_name} {col_type}")
                added_cols.add(col_name)

        # Backfill Day 3 columns for pre-existing Day 2 cases without overwriting human overrides.
        if "ai_verdict" in added_cols:
            conn.exec_driver_sql(
                """
                UPDATE cases
                SET ai_verdict = verdict,
                    ai_severity = severity,
                    ai_confidence = confidence,
                    ai_summary = summary
                WHERE latest_run_id IS NOT NULL AND status != 'UNTRIAGED' AND ai_verdict IS NULL
                """
            )
        if "latest_activity_at" in added_cols:
            conn.exec_driver_sql(
                """
                UPDATE cases
                SET latest_activity_at = COALESCE(updated_at, created_at)
                WHERE latest_activity_at IS NULL
                """
            )
        conn.exec_driver_sql(
            """
            UPDATE cases
            SET closure_history = '[]'
            WHERE closure_history IS NULL
            """
        )

        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_cases_latest_activity ON cases(latest_activity_at)"
        )


def _migrate_analysts_table(target_engine: Engine) -> None:
    """Safely add the email column and unique index to existing analysts tables."""
    inspector = inspect(target_engine)
    if "analysts" not in inspector.get_table_names():
        return

    existing_cols = {col["name"] for col in inspector.get_columns("analysts")}
    with target_engine.begin() as conn:
        if "email" not in existing_cols:
            conn.exec_driver_sql("ALTER TABLE analysts ADD COLUMN email VARCHAR(254)")
        conn.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_analysts_email ON analysts (email)"
        )


def init_db(target_engine: Engine = engine) -> None:
    """Import ORM models and create any missing database tables/columns."""
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=target_engine)
    _migrate_sqlite_cases_table(target_engine)
    _migrate_analysts_table(target_engine)
