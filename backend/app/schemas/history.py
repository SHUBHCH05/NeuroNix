"""Request and response schemas for security incident history."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.common import (
    AIInterpretation,
    ExtractedIndicators,
    RiskCategory,
    ScannerFindings,
)


class HistoryItemSummary(BaseModel):
    """Compact summary item returned in history list responses."""

    incident_id: str
    analysis_type: str
    risk_category: RiskCategory
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    title: str
    source_platform: Optional[str] = None
    filename: Optional[str] = None
    file_sha256: Optional[str] = None
    created_at: datetime


class HistoryListResponse(BaseModel):
    """Paginated list of stored security incidents."""

    items: List[HistoryItemSummary] = Field(default_factory=list)
    total: int
    limit: int
    offset: int


class HistoryItemDetail(BaseModel):
    """Full stored incident detail record."""

    incident_id: str
    analysis_type: str
    risk_category: RiskCategory
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    title: str
    source_platform: Optional[str] = None
    sender_phone: Optional[str] = None
    sender_email: Optional[str] = None
    sender_name: Optional[str] = None
    filename: Optional[str] = None
    file_sha256: Optional[str] = None
    file_size: Optional[int] = None
    mime_type: Optional[str] = None
    content_preview: Optional[str] = None
    warning_signs: List[str] = Field(default_factory=list)
    suspicious_indicators: List[str] = Field(default_factory=list)
    confirmed_indicators: List[str] = Field(default_factory=list)
    extracted_indicators: ExtractedIndicators
    explanation: str
    scanner_findings: ScannerFindings
    ai_interpretation: AIInterpretation
    recommended_actions: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class DeleteIncidentResponse(BaseModel):
    """Response confirming deletion of a single incident."""

    deleted: bool
    incident_id: str


class ClearHistoryResponse(BaseModel):
    """Response confirming deletion of all stored incidents."""

    deleted_count: int
