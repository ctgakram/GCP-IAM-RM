"""Analyzer service (Cloud Run, Pub/Sub push subscriber).

Phase 0: health endpoint only.
Phases 3-6 add: deduplicate -> identify event type -> enrich context -> run
rules -> score risk -> persist finding -> raise alert -> evaluate remediation policy.
"""

from common.app import create_service_app

app = create_service_app(
    service="analyzer",
    title="Security Monitor - Analyzer",
    description="Consumes normalized events, runs security rules and calculates risk.",
)
