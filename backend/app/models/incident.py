"""SQLAlchemy model for persisted security analysis incidents."""

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Incident(Base):
    """Stored security analysis incident for history and threat correlation."""

    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    analysis_type: Mapped[str] = mapped_column(String(32), index=True)
    risk_category: Mapped[str] = mapped_column(String(32), index=True)
    risk_score: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[float] = mapped_column(Float)
    title: Mapped[str] = mapped_column(String(255))

    source_platform: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sender_phone: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    sender_email: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    sender_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    file_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    file_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mime_type: Mapped[str | None] = mapped_column(String(128), nullable=True)

    content_preview: Mapped[str | None] = mapped_column(String(500), nullable=True)

    warning_signs_json: Mapped[str] = mapped_column(Text, default="[]")
    suspicious_indicators_json: Mapped[str] = mapped_column(Text, default="[]")
    confirmed_indicators_json: Mapped[str] = mapped_column(Text, default="[]")
    extracted_indicators_json: Mapped[str] = mapped_column(Text, default="{}")
    explanation: Mapped[str] = mapped_column(Text, default="")
    scanner_findings_json: Mapped[str] = mapped_column(Text, default="{}")
    ai_interpretation_json: Mapped[str] = mapped_column(Text, default="{}")
    recommended_actions_json: Mapped[str] = mapped_column(Text, default="[]")
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, index=True
    )
