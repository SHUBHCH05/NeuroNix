"""Database engine, session factory, and FastAPI dependency."""

from typing import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.database.base import Base


def create_db_engine(database_url: str):
    """Create a SQLAlchemy engine configured for SQLite or standard SQL backends."""
    connect_args = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    return create_engine(database_url, connect_args=connect_args, future=True)


_settings = get_settings()
engine = create_db_engine(_settings.resolved_database_url)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def init_db(target_engine=None) -> None:
    """Create database tables if they do not already exist and apply safe column migrations."""
    import app.models.incident  # noqa: F401
    import app.models.settings  # noqa: F401

    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)

    inspector = inspect(eng)
    if "user_settings" in inspector.get_table_names():
        cols = {c["name"] for c in inspector.get_columns("user_settings")}
        if "preferred_language" not in cols:
            with eng.begin() as conn:
                conn.execute(
                    text(
                        "ALTER TABLE user_settings ADD COLUMN preferred_language VARCHAR(8) DEFAULT 'en'"
                    )
                )


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
