"""Request and response schemas for message, file, and hash analysis."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from app.i18n import normalize_language
from app.schemas.common import (
    AIInterpretation,
    ExtractedIndicators,
    RiskCategory,
    ScannerFindings,
)
from app.security.validators import is_valid_sha256


class MessageAnalyzeRequest(BaseModel):
    """Input payload for suspicious message analysis."""

    content: str = Field(..., min_length=1, max_length=20000)
    sender_phone: Optional[str] = Field(default=None, max_length=64)
    sender_email: Optional[str] = Field(default=None, max_length=255)
    sender_name: Optional[str] = Field(default=None, max_length=255)
    source_platform: Optional[str] = Field(default=None, max_length=64)
    urls: List[str] = Field(default_factory=list, max_length=50)
    context: Optional[str] = Field(default=None, max_length=2000)
    save_to_history: bool = True
    language: str = "en"

    @field_validator("language")
    @classmethod
    def _normalize_msg_lang(cls, value: str) -> str:
        return normalize_language(value)

    @field_validator("content")
    @classmethod
    def content_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Message content cannot be empty or whitespace only.")
        return value


class MessageAnalyzeResponse(BaseModel):
    """Structured analysis result for a message."""

    incident_id: Optional[str] = None
    risk_category: RiskCategory
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    warning_signs: List[str] = Field(default_factory=list)
    suspicious_indicators: List[str] = Field(default_factory=list)
    confirmed_indicators: List[str] = Field(default_factory=list)
    extracted_indicators: ExtractedIndicators
    explanation: str
    scanner_findings: ScannerFindings
    ai_interpretation: AIInterpretation
    recommended_actions: List[str] = Field(default_factory=list)
    created_at: datetime


class FileHashCheckRequest(BaseModel):
    """Pre-upload SHA-256 threat intelligence lookup request."""

    sha256: str = Field(..., min_length=64, max_length=64)
    filename: str = Field(..., min_length=1, max_length=255)
    file_size: int = Field(..., ge=0)
    mime_type: Optional[str] = Field(default=None, max_length=128)
    save_to_history: bool = False
    language: str = "en"

    @field_validator("language")
    @classmethod
    def _normalize_hash_lang(cls, value: str) -> str:
        return normalize_language(value)

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not is_valid_sha256(cleaned):
            raise ValueError("sha256 must be a valid 64-character hexadecimal digest.")
        return cleaned


class FileHashCheckResponse(BaseModel):
    """Result of checking a file SHA-256 hash prior to external upload."""

    sha256: str
    filename: str
    known_threat: bool
    consent_required: bool
    privacy_explanation: str
    risk_category: RiskCategory
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    warning_signs: List[str] = Field(default_factory=list)
    confirmed_indicators: List[str] = Field(default_factory=list)
    suspicious_indicators: List[str] = Field(default_factory=list)
    scanner_findings: ScannerFindings
    recommended_actions: List[str] = Field(default_factory=list)
    incident_id: Optional[str] = None
    created_at: datetime


class FileAnalyzeResponse(BaseModel):
    """Structured analysis result for an uploaded file."""

    incident_id: Optional[str] = None
    filename: str
    file_type: str
    mime_type: str
    file_size: int
    sha256: str
    consent_required: bool
    privacy_explanation: Optional[str] = None
    risk_category: RiskCategory
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    warning_signs: List[str] = Field(default_factory=list)
    suspicious_indicators: List[str] = Field(default_factory=list)
    confirmed_indicators: List[str] = Field(default_factory=list)
    extracted_indicators: ExtractedIndicators
    file_inspection: Dict[str, Any] = Field(default_factory=dict)
    explanation: str
    scanner_findings: ScannerFindings
    ai_interpretation: AIInterpretation
    recommended_actions: List[str] = Field(default_factory=list)
    created_at: datetime
