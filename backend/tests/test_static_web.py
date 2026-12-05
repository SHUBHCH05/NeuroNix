"""Tests for optional unified Flutter Web SPA hosting and API route precedence."""

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.config import Settings
from app.database.base import Base
from app.database.session import create_db_engine, get_db
from app.main import create_app


def test_static_web_spa_serving_and_api_precedence(tmp_path: Path) -> None:
    web_dir = tmp_path / "static_web"
    (web_dir / "assets").mkdir(parents=True)
    (web_dir / "index.html").write_text("<html><body>NeuroNix Web</body></html>", encoding="utf-8")
    (web_dir / "flutter_bootstrap.js").write_text("console.log('boot');", encoding="utf-8")
    (web_dir / "assets" / "FontManifest.json").write_text("[]", encoding="utf-8")

    db_file = tmp_path / "spa_test.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        web_static_dir=str(web_dir),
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

    with TestClient(app) as spa_client:
        # Root returns index.html
        r_root = spa_client.get("/")
        assert r_root.status_code == 200
        assert "NeuroNix Web" in r_root.text

        # Static assets return exact files
        r_js = spa_client.get("/flutter_bootstrap.js")
        assert r_js.status_code == 200
        assert "console.log('boot');" in r_js.text

        r_asset = spa_client.get("/assets/FontManifest.json")
        assert r_asset.status_code == 200
        assert r_asset.text == "[]"

        # Client-side SPA route falls back to index.html
        r_spa = spa_client.get("/history/123")
        assert r_spa.status_code == 200
        assert "NeuroNix Web" in r_spa.text

        # /health and /api/* take strict precedence
        r_health = spa_client.get("/health")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"

        # Unknown /api/* path returns normal JSON 404 instead of index.html
        r_api_404 = spa_client.get("/api/unknown-endpoint")
        assert r_api_404.status_code == 404
        assert r_api_404.json()["detail"] == "Not Found"

        # Path traversal attempt cannot escape static_web
        r_trav = spa_client.get("/%2e%2e/spa_test.db")
        assert r_trav.status_code in (200, 404)
        assert "SQLite" not in r_trav.text

    engine.dispose()
