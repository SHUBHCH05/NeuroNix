"""Incident history endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.common import RiskCategory
from app.schemas.history import (
    ClearHistoryResponse,
    DeleteIncidentResponse,
    HistoryItemDetail,
    HistoryListResponse,
)
from app.services.history_service import (
    clear_all_incidents,
    delete_incident,
    get_incident_detail,
    list_incidents,
)

router = APIRouter(prefix="/api/history", tags=["history"])


@router.get("", response_model=HistoryListResponse)
async def list_history_endpoint(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    analysis_type: Optional[str] = Query(default=None),
    risk_category: Optional[RiskCategory] = Query(default=None),
    db: Session = Depends(get_db),
) -> HistoryListResponse:
    """List saved security incidents ordered newest first."""
    items, total = list_incidents(
        db,
        limit=limit,
        offset=offset,
        analysis_type=analysis_type,
        risk_category=risk_category.value if risk_category else None,
    )
    return HistoryListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{incident_id}", response_model=HistoryItemDetail)
async def get_history_item_endpoint(
    incident_id: str,
    db: Session = Depends(get_db),
) -> HistoryItemDetail:
    """Retrieve full details for a single stored incident."""
    detail = get_incident_detail(db, incident_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return detail


@router.delete("/{incident_id}", response_model=DeleteIncidentResponse)
async def delete_history_item_endpoint(
    incident_id: str,
    db: Session = Depends(get_db),
) -> DeleteIncidentResponse:
    """Delete a single stored incident by ID."""
    deleted = delete_incident(db, incident_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return DeleteIncidentResponse(deleted=True, incident_id=incident_id)


@router.delete("", response_model=ClearHistoryResponse)
async def clear_history_endpoint(
    db: Session = Depends(get_db),
) -> ClearHistoryResponse:
    """Delete all stored incidents."""
    deleted_count = clear_all_incidents(db)
    return ClearHistoryResponse(deleted_count=deleted_count)
