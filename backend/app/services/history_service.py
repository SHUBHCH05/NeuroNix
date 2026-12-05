"""Database persistence service for incident history."""

import json
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models.incident import Incident
from app.schemas.common import (
    AIInterpretation,
    ExtractedIndicators,
    RiskCategory,
    ScannerFindings,
)
from app.schemas.history import HistoryItemDetail, HistoryItemSummary


def create_incident(
    db: Session,
    *,
    analysis_type: str,
    risk_category: RiskCategory,
    risk_score: int,
    confidence: float,
    title: str,
    warning_signs: List[str],
    suspicious_indicators: List[str],
    confirmed_indicators: List[str],
    extracted_indicators: ExtractedIndicators,
    explanation: str,
    scanner_findings: ScannerFindings,
    ai_interpretation: AIInterpretation,
    recommended_actions: List[str],
    source_platform: Optional[str] = None,
    sender_phone: Optional[str] = None,
    sender_email: Optional[str] = None,
    sender_name: Optional[str] = None,
    filename: Optional[str] = None,
    file_sha256: Optional[str] = None,
    file_size: Optional[int] = None,
    mime_type: Optional[str] = None,
    content_preview: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Incident:
    """Persist an analyzed security incident and return the saved ORM row."""
    incident = Incident(
        analysis_type=analysis_type,
        risk_category=risk_category.value,
        risk_score=risk_score,
        confidence=confidence,
        title=title[:255],
        source_platform=source_platform,
        sender_phone=sender_phone,
        sender_email=sender_email,
        sender_name=sender_name,
        filename=filename,
        file_sha256=file_sha256,
        file_size=file_size,
        mime_type=mime_type,
        content_preview=content_preview[:500] if content_preview else None,
        warning_signs_json=json.dumps(warning_signs),
        suspicious_indicators_json=json.dumps(suspicious_indicators),
        confirmed_indicators_json=json.dumps(confirmed_indicators),
        extracted_indicators_json=extracted_indicators.model_dump_json(),
        explanation=explanation,
        scanner_findings_json=scanner_findings.model_dump_json(),
        ai_interpretation_json=ai_interpretation.model_dump_json(),
        recommended_actions_json=json.dumps(recommended_actions),
        metadata_json=json.dumps(metadata or {}),
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def list_incidents(
    db: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    analysis_type: Optional[str] = None,
    risk_category: Optional[str] = None,
) -> Tuple[List[HistoryItemSummary], int]:
    """Return paginated incident summaries and total matching count."""
    filters = []
    if analysis_type:
        filters.append(Incident.analysis_type == analysis_type)
    if risk_category:
        filters.append(Incident.risk_category == risk_category)

    count_stmt = select(func.count(Incident.id)).where(*filters)
    total = db.execute(count_stmt).scalar_one()

    stmt = (
        select(Incident)
        .where(*filters)
        .order_by(Incident.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = db.execute(stmt).scalars().all()
    items = [
        HistoryItemSummary(
            incident_id=row.id,
            analysis_type=row.analysis_type,
            risk_category=RiskCategory(row.risk_category),
            risk_score=row.risk_score,
            confidence=row.confidence,
            title=row.title,
            source_platform=row.source_platform,
            filename=row.filename,
            file_sha256=row.file_sha256,
            created_at=row.created_at,
        )
        for row in rows
    ]
    return items, int(total)


def get_incident_detail(db: Session, incident_id: str) -> Optional[HistoryItemDetail]:
    """Return full incident detail by ID, or None if missing."""
    row = db.get(Incident, incident_id)
    if not row:
        return None
    return HistoryItemDetail(
        incident_id=row.id,
        analysis_type=row.analysis_type,
        risk_category=RiskCategory(row.risk_category),
        risk_score=row.risk_score,
        confidence=row.confidence,
        title=row.title,
        source_platform=row.source_platform,
        sender_phone=row.sender_phone,
        sender_email=row.sender_email,
        sender_name=row.sender_name,
        filename=row.filename,
        file_sha256=row.file_sha256,
        file_size=row.file_size,
        mime_type=row.mime_type,
        content_preview=row.content_preview,
        warning_signs=json.loads(row.warning_signs_json or "[]"),
        suspicious_indicators=json.loads(row.suspicious_indicators_json or "[]"),
        confirmed_indicators=json.loads(row.confirmed_indicators_json or "[]"),
        extracted_indicators=ExtractedIndicators.model_validate_json(
            row.extracted_indicators_json or "{}"
        ),
        explanation=row.explanation,
        scanner_findings=ScannerFindings.model_validate_json(
            row.scanner_findings_json or "{}"
        ),
        ai_interpretation=AIInterpretation.model_validate_json(
            row.ai_interpretation_json or "{}"
        ),
        recommended_actions=json.loads(row.recommended_actions_json or "[]"),
        metadata=json.loads(row.metadata_json or "{}"),
        created_at=row.created_at,
    )


def delete_incident(db: Session, incident_id: str) -> bool:
    """Delete a single incident by ID; return True if deleted."""
    row = db.get(Incident, incident_id)
    if not row:
        return False
    db.delete(row)
    db.commit()
    return True


def clear_all_incidents(db: Session) -> int:
    """Delete all incidents and return the number of deleted rows."""
    result = db.execute(delete(Incident))
    db.commit()
    return int(result.rowcount or 0)
