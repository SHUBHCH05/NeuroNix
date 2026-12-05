"""Tests for health endpoint, CORS, rate limiting, and privacy-safe logging."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.database.base import Base
from app.database.session import create_db_engine, get_db
from app.main import create_app
from app.security.logging import RedactingFilter, redact_dict
from sqlalchemy.orm import sessionmaker


def test_health_endpoint(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "version" in body
    caps = body["capabilities"]
    assert caps["message_analysis"] is True
    assert caps["file_analysis"] is True
    assert caps["file_hash_check"] is True
    assert caps["history"] is True
    assert caps["call_analysis"] is True
    assert caps["settings"] is True
    assert caps["threat_intelligence"] is True
    assert caps["security_training"] is True
    assert caps["external_threat_intel_configured"] is False
    assert caps["ai_interpretation_configured"] is False


def test_cors_headers_present(client: TestClient) -> None:
    resp = client.options(
        "/api/analyze/message",
        headers={
            "Origin": "http://localhost:5000",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert resp.status_code in (200, 204)
    assert resp.headers.get("access-control-allow-origin") == "*"


def test_rate_limiter_enforced(tmp_path: Path) -> None:
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'rl.db').as_posix()}",
        rate_limit_requests=2,
        rate_limit_window_seconds=60,
    )
    engine = create_db_engine(settings.database_url)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, future=True)

    app = create_app(settings_override=settings)

    def _db():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _db
    with TestClient(app) as limited_client:
        assert limited_client.get("/api/history").status_code == 200
        assert limited_client.get("/api/history").status_code == 200
        third = limited_client.get("/api/history")
        assert third.status_code == 429
        assert "Retry-After" in third.headers
    engine.dispose()


def test_logging_redacts_sensitive_fields() -> None:
    sanitized = redact_dict(
        {
            "content": "secret otp 123456",
            "api_key": "super-secret-value",
            "nested": {"transcript": "private call", "safe": "ok"},
            "platform": "SMS",
        }
    )
    assert sanitized["content"] == "[REDACTED]"
    assert sanitized["api_key"] == "[REDACTED]"
    assert sanitized["nested"]["transcript"] == "[REDACTED]"
    assert sanitized["nested"]["safe"] == "ok"
    assert sanitized["platform"] == "SMS"

    import logging

    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname="",
        lineno=0,
        msg="Failed request with x-apikey=abc123secret",
        args=(),
        exc_info=None,
    )
    RedactingFilter().filter(record)
    assert "abc123secret" not in record.msg
    assert "[REDACTED]" in record.msg
