"""Shared schemas for risk levels, indicators, scanner results, and AI interpretation."""

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class RiskCategory(str, Enum):
    """Exact standardized NeuroNix risk categories."""

    LOW_RISK = "Low Risk"
    SUSPICIOUS = "Suspicious"
    HIGH_RISK = "High Risk"
    CRITICAL_RISK = "Critical Risk"
    INCONCLUSIVE = "Inconclusive"


class ExtractedIndicators(BaseModel):
    """Structured indicators extracted from messages, files, or transcripts."""

    phone_numbers: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    payment_ids: List[str] = Field(default_factory=list)
    hashes: List[str] = Field(default_factory=list)
    impersonated_orgs: List[str] = Field(default_factory=list)


class ScannerFindings(BaseModel):
    """Confirmed scanner/static findings, explicitly separate from AI interpretation."""

    provider: str = Field(
        default="static_only",
        description="virustotal | static_only | simulated",
    )
    status: str = Field(
        default="completed",
        description="completed | not_found | skipped_no_consent | unavailable | simulated",
    )
    queried_externally: bool = False
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    undetected_count: int = 0
    total_engines: int = 0
    detections: List[str] = Field(default_factory=list)
    static_findings: List[str] = Field(default_factory=list)
    note: str = "Zero detections do not guarantee a file or message is safe."


class AIInterpretation(BaseModel):
    """Advisory AI or heuristic interpretation, separate from confirmed scanner detections."""

    mode: str = Field(
        default="fallback_heuristic",
        description="gemini | fallback_heuristic | simulated",
    )
    is_fallback: bool = False
    summary: str = ""
    detected_tactics: List[str] = Field(default_factory=list)
    reasoning: str = ""
    disclaimer: str = "AI interpretation is advisory and does not constitute proof."


class HealthResponse(BaseModel):
    """Service health and capability matrix."""

    status: str
    version: str
    capabilities: Dict[str, Any]
