"""Ingestion service (Cloud Run, Eventarc target).

Phase 0: health endpoint only.
Phase 2 adds: receive Eventarc CloudEvents -> validate -> normalize -> stamp
receive_time -> publish to Pub/Sub -> return quickly. No risk analysis here.
"""

from common.app import create_service_app

app = create_service_app(
    service="ingestion",
    title="Security Monitor - Ingestion",
    description="Receives Eventarc CloudEvents, normalizes them and publishes to Pub/Sub.",
)
