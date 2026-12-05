"""Privacy, consent, and retention settings endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database.session import get_db
from app.schemas.call_settings import UserSettingsPayload, UserSettingsResponse
from app.services.settings_service import get_user_settings, update_user_settings

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("", response_model=UserSettingsResponse)
async def get_settings_endpoint(
    settings_config: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> UserSettingsResponse:
    """Retrieve current privacy, retention, and consent preferences."""
    return get_user_settings(db, settings_config)


@router.put("", response_model=UserSettingsResponse)
async def update_settings_endpoint(
    payload: UserSettingsPayload,
    settings_config: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> UserSettingsResponse:
    """Persist updated privacy, retention, and consent preferences."""
    return update_user_settings(db, payload, settings_config)
