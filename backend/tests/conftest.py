"""Pytest fixtures for isolated database and mock/simulated external services."""

from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.database.base import Base
from app.database.session import create_db_engine, get_db
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test_neuronix.db"
    return Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        virustotal_api_key="",
        gemini_api_key="",
        max_file_size_mb=1,
        max_zip_entries=20,
        max_zip_uncompressed_mb=2,
        max_zip_compression_ratio=50.0,
        rate_limit_requests=200,
        rate_limit_window_seconds=60,
    )


@pytest.fixture()
def db_session(test_settings: Settings) -> Generator[Session, None, None]:
    engine = create_db_engine(test_settings.database_url)
    import app.models.incident  # noqa: F401
    import app.models.settings  # noqa: F401

    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=engine, future=True
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(test_settings: Settings, db_session: Session) -> Generator[TestClient, None, None]:
    app = create_app(settings_override=test_settings)

    def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
