"""Dashboard REST API.

Phase 0: ``GET /api/health`` plus OpenAPI docs at ``/api/docs``.
Phase 7 adds the findings, events, identities, resources, rules, risk,
remediation and analytics endpoints listed in brief section 26.
"""

from fastapi.middleware.cors import CORSMiddleware

from common.app import create_service_app
from common.config import get_settings

app = create_service_app(
    service="api",
    title="Security Monitor - API",
    description="Read API for the dashboard and approval endpoint for controlled remediation.",
    health_path="/api/health",
    path_prefix="/api",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)
