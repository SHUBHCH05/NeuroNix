"""Threat intelligence correlation endpoints."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.intel_training import CorrelateRequest, CorrelateResponse
from app.services.threat_intel_service import (
    IncidentNotFoundError,
    correlate_threat_indicators,
)

router = APIRouter(prefix="/api/threat-intelligence", tags=["threat-intelligence"])


@router.post("/correlate", response_model=CorrelateResponse)
async def correlate_endpoint(
    payload: CorrelateRequest,
    db: Session = Depends(get_db),
) -> CorrelateResponse:
    """Correlate indicators across stored incidents and return evidence + timeline."""
    try:
        return correlate_threat_indicators(db, payload)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
