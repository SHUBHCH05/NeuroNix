"""Application configuration loaded from environment variables and .env."""

from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ENV_FILE = BACKEND_DIR / ".env"


class Settings(BaseSettings):
    """Typed backend configuration with safe local defaults."""

    model_config = SettingsConfigDict(
        env_file=str(DEFAULT_ENV_FILE) if DEFAULT_ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "NeuroNix Security API"
    app_version: str = "0.2.0"
    environment: str = "development"
    debug: bool = False

    database_url: str = Field(
        default=f"sqlite:///{(BACKEND_DIR / 'neuronix.db').as_posix()}"
    )
    cors_origins: str = "*"

    max_message_length: int = 20000
    max_file_size_mb: int = 25
    max_audio_size_mb: int = 50
    max_zip_entries: int = 500
    max_zip_uncompressed_mb: int = 100
    max_zip_compression_ratio: float = 100.0

    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60

    virustotal_api_key: str = ""
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"
    external_api_timeout_seconds: float = 15.0

    default_save_history: bool = True
    default_external_upload_consent: bool = False
    default_retention_days: int = 30
    web_static_dir: str = ""

    @property
    def resolved_database_url(self) -> str:
        """Resolve relative SQLite paths against BACKEND_DIR so DB stays in backend/."""
        if self.database_url.startswith("sqlite:///./"):
            rel = self.database_url[len("sqlite:///./") :]
            return f"sqlite:///{(BACKEND_DIR / rel).as_posix()}"
        return self.database_url

    @property
    def cors_origin_list(self) -> List[str]:
        raw = self.cors_origins.strip()
        if not raw or raw == "*":
            return ["*"]
        return [item.strip() for item in raw.split(",") if item.strip()]

    @property
    def max_file_size_bytes(self) -> int:
        return self.max_file_size_mb * 1024 * 1024

    @property
    def max_audio_size_bytes(self) -> int:
        return self.max_audio_size_mb * 1024 * 1024

    @property
    def max_zip_uncompressed_bytes(self) -> int:
        return self.max_zip_uncompressed_mb * 1024 * 1024

    @property
    def has_virustotal_key(self) -> bool:
        return bool(self.virustotal_api_key and self.virustotal_api_key.strip())

    @property
    def has_gemini_key(self) -> bool:
        return bool(self.gemini_api_key and self.gemini_api_key.strip())

    @property
    def resolved_web_static_dir(self) -> Optional[Path]:
        """Return static Flutter Web build directory if configured and present on disk."""
        candidates: List[Path] = []
        if self.web_static_dir and self.web_static_dir.strip():
            candidates.append(Path(self.web_static_dir.strip()))
        else:
            candidates.append(BACKEND_DIR / "static_web")
            candidates.append(Path("/app/static_web"))

        for candidate in candidates:
            if candidate.is_dir() and (candidate / "index.html").is_file():
                return candidate
        return None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
