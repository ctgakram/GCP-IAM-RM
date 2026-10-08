"""Factory for the FastAPI app used by every backend service.

Each service (ingestion, analyzer, api, remediation) builds its app through
``create_service_app`` so logging and health checks behave identically.
The health path deliberately avoids names ending in "z" (e.g. ``/healthz``),
because Cloud Run reserves some of those paths.
"""

from fastapi import APIRouter, FastAPI
from pydantic import BaseModel

from common import __version__
from common.config import get_settings
from common.logging import configure_logging


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    remediation_enabled: bool
    dry_run: bool


def create_service_app(
    service: str,
    title: str,
    description: str,
    health_path: str = "/health",
    path_prefix: str = "",
) -> FastAPI:
    settings = get_settings()
    configure_logging(service, settings.log_level)

    app = FastAPI(
        title=title,
        description=description,
        version=__version__,
        docs_url=f"{path_prefix}/docs",
        redoc_url=None,
        openapi_url=f"{path_prefix}/openapi.json",
    )
    router = APIRouter(tags=["health"])

    @router.get(health_path, response_model=HealthResponse)
    def health() -> HealthResponse:
        current = get_settings()
        return HealthResponse(
            status="ok",
            service=service,
            version=__version__,
            environment=current.app_env,
            remediation_enabled=current.remediation_enabled,
            dry_run=current.dry_run,
        )

    app.include_router(router)
    return app
