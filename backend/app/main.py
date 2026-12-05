"""FastAPI application factory and entrypoint."""

from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    analyze,
    health,
    history,
    settings as settings_api,
    threat_intelligence,
    training,
)
from app.config import Settings, get_settings
from app.database.session import init_db
from app.security.logging import get_logger
from app.security.rate_limiter import RateLimitMiddleware, SlidingWindowRateLimiter

logger = get_logger(__name__)


def create_app(settings_override: Optional[Settings] = None) -> FastAPI:
    """Build and configure the FastAPI application."""
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        init_db()
        logger.info("NeuroNix backend initialized (version=%s)", settings.app_version)
        yield

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="NeuroNix defensive security analysis API.",
        lifespan=lifespan,
    )

    if settings_override is not None:
        application.dependency_overrides[get_settings] = lambda: settings_override

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    limiter = SlidingWindowRateLimiter(
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    application.add_middleware(RateLimitMiddleware, limiter=limiter)
    application.state.rate_limiter = limiter

    application.include_router(health.router)
    application.include_router(analyze.router)
    application.include_router(history.router)
    application.include_router(settings_api.router)
    application.include_router(threat_intelligence.router)
    application.include_router(training.router)

    return application


app = create_app()
