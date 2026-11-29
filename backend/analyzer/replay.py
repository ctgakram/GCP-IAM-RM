"""Replay dead-lettered events into the events topic (D83, Phase 11).

Messages reach `security-events-dead-letter` after `max_delivery_attempts` failed pushes.
Phase 10 showed the cause can be transient (a 10,000-event burst against the instance cap:
HTTP 429 / aborted requests), so a scheduled job replays them. Bounded and safe:

* only messages that decode to a valid NormalizedSecurityEvent are replayed: a malformed
  or hostile message stays in the dead-letter queue for a person to inspect;
* each message is replayed at most `max_replays` times (attribute `replay_count`), so a
  message that keeps failing cannot loop forever;
* a dead-lettered message is acknowledged only after its republish succeeded;
* processing is idempotent (event-ID dedup), so replaying an event that was in fact
  processed is acknowledged as a duplicate and changes nothing.

Remediation requests are never replayed automatically (an operator decides).
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from pydantic import ValidationError

from models.events import NormalizedSecurityEvent

logger = logging.getLogger(__name__)

REPLAY_COUNT = "replay_count"
# Attributes Pub/Sub adds when dead-lettering; dropped so a replay looks like a new delivery.
_DEAD_LETTER_ATTRS = ("CloudPubSubDeadLetterSource",)


@dataclass(frozen=True)
class DeadLetter:
    ack_id: str
    message_id: str
    data: bytes
    attributes: dict[str, str]


class DeadLetterQueue(Protocol):
    def pull(self, max_messages: int) -> list[DeadLetter]: ...
    def publish(self, data: bytes, attributes: dict[str, str]) -> None: ...
    def ack(self, ack_ids: list[str]) -> None: ...


def replay_dead_letters(
    queue: DeadLetterQueue,
    max_messages: int = 1000,
    max_replays: int = 3,
    select: Callable[[DeadLetter], bool] = lambda _m: True,
    execute: bool = True,
) -> dict[str, int]:
    """One pass over the dead-letter subscription. Returns counts per outcome.

    Messages that are not replayed are left unacknowledged; they stay in the subscription
    (7-day retention) and come back after the ack deadline, so a pass stops as soon as it
    pulls a message it has already seen.
    """
    counts: Counter[str] = Counter()
    seen: set[str] = set()
    while sum(counts.values()) < max_messages:
        batch = queue.pull(min(100, max_messages - sum(counts.values())))
        fresh = [m for m in batch if m.message_id not in seen]
        if not fresh:
            break
        done: list[str] = []
        for m in fresh:
            seen.add(m.message_id)
            outcome = _replay_one(queue, m, max_replays, select, execute)
            counts[outcome] += 1
            if outcome == "replayed":
                done.append(m.ack_id)
        if done:
            queue.ack(done)
    result = dict(counts)
    if result:
        logger.info("dead-letter replay pass", extra={"counts": result})
    return result


def _replay_one(queue, m: DeadLetter, max_replays, select, execute) -> str:
    if not select(m):
        return "skipped"
    try:
        event = NormalizedSecurityEvent.model_validate_json(m.data)
    except (ValidationError, ValueError):
        logger.warning("dead letter is not a valid event; kept", extra={"message_id": m.message_id})
        return "kept_invalid"
    try:
        replays = int(m.attributes.get(REPLAY_COUNT, "0"))
    except ValueError:
        replays = max_replays
    if replays >= max_replays:
        logger.warning(
            "dead letter reached the replay limit; kept",
            extra={"message_id": m.message_id, "event_id": event.event_id, "replays": replays},
        )
        return "kept_replay_limit"
    if not execute:
        return "would_replay"
    attrs = {k: v for k, v in m.attributes.items() if not k.startswith(_DEAD_LETTER_ATTRS)}
    attrs.update({REPLAY_COUNT: str(replays + 1), "replayed_from": "dead-letter"})
    try:
        queue.publish(m.data, attrs)
    except Exception:
        logger.exception("dead-letter republish failed; kept", extra={"event_id": event.event_id})
        return "publish_failed"
    return "replayed"


class PubSubDeadLetterQueue:
    """The inspection subscription of the dead-letter topic and the events topic."""

    def __init__(self, project: str, subscription: str, topic: str) -> None:
        from google.cloud import pubsub_v1

        self._sub = pubsub_v1.SubscriberClient()
        self._pub = pubsub_v1.PublisherClient()
        self._sub_path = self._sub.subscription_path(project, subscription)
        self._topic = self._pub.topic_path(project, topic)

    def pull(self, max_messages: int) -> list[DeadLetter]:
        from google.api_core.exceptions import DeadlineExceeded

        try:
            resp = self._sub.pull(
                request={"subscription": self._sub_path, "max_messages": max_messages}, timeout=30
            )
        except DeadlineExceeded:  # nothing to pull
            return []
        return [
            DeadLetter(r.ack_id, r.message.message_id, r.message.data, dict(r.message.attributes))
            for r in resp.received_messages
        ]

    def publish(self, data: bytes, attributes: dict[str, str]) -> None:
        self._pub.publish(self._topic, data, **attributes).result(timeout=60)

    def ack(self, ack_ids: list[str]) -> None:
        self._sub.acknowledge(request={"subscription": self._sub_path, "ack_ids": ack_ids})
