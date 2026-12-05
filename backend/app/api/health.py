"""Health check endpoint."""

from fastapi import APIRouter, Depends

from app.config import Settings, get_settings
from app.schemas.common import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return service status, version, and enabled capabilities."""
    return HealthResponse(
        status="ok",
        version=settings.app_version,
        capabilities={
            "message_analysis": True,
            "file_analysis": True,
            "file_hash_check": True,
            "history": True,
            "call_analysis": True,
            "settings": True,
            "threat_intelligence": True,
            "security_training": True,
            "multilingual": True,
            "supported_languages": ["en", "hi", "mr"],
            "external_threat_intel_configured": settings.has_virustotal_key,
            "ai_interpretation_configured": settings.has_gemini_key,
        },
    )
