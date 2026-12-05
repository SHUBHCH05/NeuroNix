"""Schemas for threat intelligence correlation and security training scenarios."""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator

from app.i18n import normalize_language
from app.schemas.common import ExtractedIndicators, RiskCategory


class CorrelateRequest(BaseModel):
    """Input observables or incident ID to correlate against stored incidents."""

    incident_id: Optional[str] = None
    phone_numbers: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    hashes: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    payment_ids: List[str] = Field(default_factory=list)
    impersonated_orgs: List[str] = Field(default_factory=list)
    text: Optional[str] = Field(default=None, max_length=10000)
    language: str = "en"

    @field_validator("language")
    @classmethod
    def _normalize_corr_lang(cls, value: str) -> str:
        return normalize_language(value)


class CorrelatedIncidentItem(BaseModel):
    """A stored incident sharing one or more observable indicators with the query."""

    incident_id: str
    title: str
    analysis_type: str
    risk_category: RiskCategory
    risk_score: int
    similarity_level: str = Field(
        description="Exact Indicator Match | High | Moderate | Low"
    )
    shared_indicators: ExtractedIndicators
    evidence: List[str] = Field(default_factory=list)
    created_at: datetime


class CorrelationTimelineEvent(BaseModel):
    """Chronological appearance of matched observables across incidents."""

    incident_id: str
    title: str
    analysis_type: str
    risk_category: RiskCategory
    risk_score: int
    matched_indicators: List[str] = Field(default_factory=list)
    created_at: datetime


class CorrelateResponse(BaseModel):
    """Cross-incident correlation findings without unsupported actor attribution."""

    query_indicators: ExtractedIndicators
    total_related: int
    overall_similarity: str = Field(
        description="None | Low | Moderate | High | Exact Indicator Match"
    )
    related_incidents: List[CorrelatedIncidentItem] = Field(default_factory=list)
    shared_indicator_summary: ExtractedIndicators
    timeline: List[CorrelationTimelineEvent] = Field(default_factory=list)
    attribution_disclaimer: str = (
        "Shared indicators or similar wording do not prove the same threat actor is responsible; "
        "correlation reflects overlapping technical or contextual observables only."
    )


class TrainingOption(BaseModel):
    """Selectable response option for a training scenario."""

    id: str
    label: str


class TrainingScenarioItem(BaseModel):
    """Public training scenario presented to the user without answer leakage."""

    id: str
    category: str
    category_label: str
    title: str
    difficulty: str
    channel: str
    sender_display: str
    prompt_content: str
    options: List[TrainingOption] = Field(default_factory=list)


class TrainingScenariosResponse(BaseModel):
    """List of available security training scenarios and supported categories."""

    scenarios: List[TrainingScenarioItem] = Field(default_factory=list)
    total: int
    categories: List[str] = Field(default_factory=list)


class TrainingSubmitRequest(BaseModel):
    """User answer submission for a training scenario."""

    scenario_id: str = Field(..., min_length=1)
    selected_option_id: str = Field(..., min_length=1)
    language: str = "en"

    @field_validator("language")
    @classmethod
    def _normalize_train_lang(cls, value: str) -> str:
        return normalize_language(value)


class TrainingSubmitResponse(BaseModel):
    """Feedback and educational explanation after answering a training scenario."""

    scenario_id: str
    category: str
    is_correct: bool
    selected_option_id: str
    correct_option_id: str
    score_awarded: int
    explanation: str
    red_flags: List[str] = Field(default_factory=list)
    safety_takeaway: str
