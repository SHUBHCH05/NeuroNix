"""SQLAlchemy model for user privacy, retention, and consent preferences."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class UserSettings(Base):
    """Singleton privacy and retention preferences row."""

    __tablename__ = "user_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    save_history_by_default: Mapped[bool] = mapped_column(Boolean, default=True)
    external_upload_consent_default: Mapped[bool] = mapped_column(Boolean, default=False)
    external_call_analysis_consent: Mapped[bool] = mapped_column(Boolean, default=False)
    history_retention_days: Mapped[int] = mapped_column(Integer, default=30)
    redact_sensitive_previews: Mapped[bool] = mapped_column(Boolean, default=True)
    preferred_call_monitor_mode: Mapped[str] = mapped_column(
        String(32), default="unsaved_only"
    )
    preferred_language: Mapped[str] = mapped_column(String(8), default="en")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now
    )
