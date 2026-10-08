"""Publish normalized events to Pub/Sub.

Delivery assumptions (brief section 11): Eventarc and Pub/Sub are at-least-once.
If publishing fails, the ingestion endpoint returns 503 so Eventarc redelivers.
A redelivered or duplicated event keeps the same deterministic ``event_id``, and the
analyzer deduplicates on it (Phase 3).
"""

import logging
import os
from typing import Protocol

from common.config import Settings
from models.events import NormalizedSecurityEvent

logger = logging.getLogger(__name__)


class EventPublisher(Protocol):
    def publish(self, event: NormalizedSecurityEvent) -> str:
        """Publish the event and return the Pub/Sub message ID."""


class PubSubEventPublisher:
    def __init__(self, project_id: str, topic: str, timeout_seconds: float = 10.0) -> None:
        from google.cloud import pubsub_v1  # imported lazily: not needed for local/log-only mode

        self._client = pubsub_v1.PublisherClient()
        self._topic_path = self._client.topic_path(project_id, topic)
        self._timeout = timeout_seconds

    def publish(self, event: NormalizedSecurityEvent) -> str:
        future = self._client.publish(
            self._topic_path,
            event.model_dump_json().encode("utf-8"),
            event_id=event.event_id,
            source=event.source.value,
            method_name=event.method_name,
        )
        return future.result(timeout=self._timeout)


class LogOnlyPublisher:
    """Local development without Pub/Sub: log the event instead of publishing it."""

    def publish(self, event: NormalizedSecurityEvent) -> str:
        logger.info("event not published (log-only mode)", extra={"event_id": event.event_id})
        return f"local-{event.event_id}"


def build_publisher(settings: Settings) -> EventPublisher:
    if settings.app_env == "lab" or os.environ.get("PUBSUB_EMULATOR_HOST"):
        project_id = settings.gcp_project_id or "local-dev-project"
        return PubSubEventPublisher(project_id, settings.pubsub_topic)
    return LogOnlyPublisher()
