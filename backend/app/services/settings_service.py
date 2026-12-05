"""Persistence service for user privacy, retention, and consent preferences."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.config import Settings
from app.models.settings import UserSettings
from app.schemas.call_settings import (
    CallMonitorMode,
    UserSettingsPayload,
    UserSettingsResponse,
)


def _get_or_create_row(db: Session, settings_config: Settings) -> UserSettings:
    row = db.get(UserSettings, 1)
    if row is None:
        row = UserSettings(
            id=1,
            save_history_by_default=settings_config.default_save_history,
            external_upload_consent_default=settings_config.default_external_upload_consent,
            external_call_analysis_consent=False,
            history_retention_days=settings_config.default_retention_days,
            redact_sensitive_previews=True,
            preferred_call_monitor_mode=CallMonitorMode.UNSAVED_ONLY.value,
            preferred_language="en",
            updated_at=datetime.now(timezone.utc),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def get_user_settings(db: Session, settings_config: Settings) -> UserSettingsResponse:
    """Return persisted privacy and consent settings."""
    row = _get_or_create_row(db, settings_config)
    return UserSettingsResponse(
        save_history_by_default=row.save_history_by_default,
        external_upload_consent_default=row.external_upload_consent_default,
        external_call_analysis_consent=row.external_call_analysis_consent,
        history_retention_days=row.history_retention_days,
        redact_sensitive_previews=row.redact_sensitive_previews,
        preferred_call_monitor_mode=CallMonitorMode(row.preferred_call_monitor_mode),
        preferred_language=row.preferred_language or "en",
        updated_at=row.updated_at,
    )


def update_user_settings(
    db: Session,
    payload: UserSettingsPayload,
    settings_config: Settings,
) -> UserSettingsResponse:
    """Update persisted privacy and consent settings."""
    row = _get_or_create_row(db, settings_config)
    row.save_history_by_default = payload.save_history_by_default
    row.external_upload_consent_default = payload.external_upload_consent_default
    row.external_call_analysis_consent = payload.external_call_analysis_consent
    row.history_retention_days = payload.history_retention_days
    row.redact_sensitive_previews = payload.redact_sensitive_previews
    row.preferred_call_monitor_mode = payload.preferred_call_monitor_mode.value
    row.preferred_language = payload.preferred_language
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return UserSettingsResponse(
        save_history_by_default=row.save_history_by_default,
        external_upload_consent_default=row.external_upload_consent_default,
        external_call_analysis_consent=row.external_call_analysis_consent,
        history_retention_days=row.history_retention_days,
        redact_sensitive_previews=row.redact_sensitive_previews,
        preferred_call_monitor_mode=CallMonitorMode(row.preferred_call_monitor_mode),
        preferred_language=row.preferred_language or "en",
        updated_at=row.updated_at,
    )
