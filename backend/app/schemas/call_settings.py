"""Request and response schemas for call recording analysis and privacy settings."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from app.i18n import normalize_language

from app.schemas.common import (
    AIInterpretation,
    ExtractedIndicators,
    RiskCategory,
    ScannerFindings,
)


class CallMonitorMode(str, Enum):
    """User-configurable call recording monitoring rule."""

    ALL_CALLS = "all_calls"
    UNSAVED_ONLY = "unsaved_only"
    SELECTED_ONLY = "selected_only"
    DISABLED = "disabled"


class AudioMetadata(BaseModel):
    """Extracted metadata and duration from an uploaded call recording."""

    audio_format: str
    duration_seconds: Optional[float] = None
    sample_rate_hz: Optional[int] = None
    channels: Optional[int] = None
    bitrate_kbps: Optional[int] = None
    file_size: int


class CallAnalyzeResponse(BaseModel):
    """Structured call recording fraud and impersonation analysis result."""

    incident_id: Optional[str] = None
    filename: str
    caller_phone: Optional[str] = None
    caller_name: Optional[str] = None
    is_saved_contact: bool
    consent_required: bool
    privacy_explanation: Optional[str] = None
    audio_metadata: AudioMetadata
    transcription_status: str = Field(
        description="completed | skipped_no_consent | unavailable | failed"
    )
    transcript: Optional[str] = None
    transcription_error: Optional[str] = None
    risk_category: RiskCategory
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    warning_signs: List[str] = Field(default_factory=list)
    suspicious_statements: List[str] = Field(default_factory=list)
    suspicious_indicators: List[str] = Field(default_factory=list)
    confirmed_indicators: List[str] = Field(default_factory=list)
    extracted_indicators: ExtractedIndicators
    explanation: str
    voice_identity_disclaimer: str = (
        "Voice or audio characteristics never prove a caller's identity; always verify independently via official channels."
    )
    scanner_findings: ScannerFindings
    ai_interpretation: AIInterpretation
    recommended_actions: List[str] = Field(default_factory=list)
    created_at: datetime


class UserSettingsPayload(BaseModel):
    """Privacy, retention, and consent preferences."""

    save_history_by_default: bool = True
    external_upload_consent_default: bool = False
    external_call_analysis_consent: bool = False
    history_retention_days: int = Field(default=30, ge=1, le=365)
    redact_sensitive_previews: bool = True
    preferred_call_monitor_mode: CallMonitorMode = CallMonitorMode.UNSAVED_ONLY
    preferred_language: str = "en"

    @field_validator("preferred_language")
    @classmethod
    def _normalize_pref_lang(cls, value: str) -> str:
        return normalize_language(value)


class UserSettingsResponse(UserSettingsPayload):
    """Persisted user settings response including update timestamp."""

    updated_at: datetime
