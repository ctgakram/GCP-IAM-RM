"""Hand a remediation request to the remediation service.

The message is just {"remediation_id": "rem-<hex>"}: the service re-reads everything else
from Firestore, so a forged or replayed message can at most repeat a step the stored record
already allows.
"""

import json
import logging
import re
from typing import Protocol

logger = logging.getLogger(__name__)

REMEDIATION_ID = re.compile(r"^rem-[0-9a-f]{24}$")


class Dispatcher(Protocol):
    def dispatch(self, remediation_id: str) -> None: ...


class PubSubDispatcher:
    def __init__(self, project_id: str, topic: str) -> None:
        from google.cloud import pubsub_v1

        self._publisher = pubsub_v1.PublisherClient()
        self._topic = self._publisher.topic_path(project_id, topic)

    def dispatch(self, remediation_id: str) -> None:
        data = json.dumps({"remediation_id": remediation_id}).encode()
        self._publisher.publish(self._topic, data, remediation_id=remediation_id).result(timeout=30)


class InlineDispatcher:
    """Runs the engine in-process (offline demo and tests)."""

    def __init__(self, engine) -> None:
        self.engine = engine

    def dispatch(self, remediation_id: str) -> None:
        self.engine.handle(remediation_id)


class LogDispatcher:
    """Local runs without Pub/Sub: the request is only logged."""

    def dispatch(self, remediation_id: str) -> None:
        logger.info(
            "remediation request not sent (local mode)", extra={"remediation_id": remediation_id}
        )


class RecordingDispatcher:
    def __init__(self) -> None:
        self.sent: list[str] = []

    def dispatch(self, remediation_id: str) -> None:
        self.sent.append(remediation_id)
