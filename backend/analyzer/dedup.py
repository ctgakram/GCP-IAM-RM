"""Idempotent event processing (brief section 11).

Pub/Sub delivers at least once, so the same event can arrive several times. Before
processing, the analyzer *claims* the event ID:

* no record                  -> claim it (PROCESSING) and process
* record DONE                -> DUPLICATE: acknowledge without processing again
* record PROCESSING, fresh   -> IN_PROGRESS: another delivery is working on it; retry later
* record PROCESSING, expired -> the earlier attempt died mid-way; take over and process

On a processing error the claim is released so the retry can claim it again. Records
carry ``expire_at`` for a Firestore TTL policy, so the collection stays bounded.
"""

import hashlib
import re
import threading
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

PROCESSING = "PROCESSING"
DONE = "DONE"

_SAFE_DOC_ID = re.compile(r"^[A-Za-z0-9.:-][A-Za-z0-9._:-]{0,499}$")


class ClaimResult(StrEnum):
    CLAIMED = "CLAIMED"
    DUPLICATE = "DUPLICATE"
    IN_PROGRESS = "IN_PROGRESS"


class ProcessedEventStore(Protocol):
    def claim(self, event_id: str, now: datetime) -> ClaimResult: ...

    def complete(self, event_id: str, now: datetime) -> None: ...

    def release(self, event_id: str) -> None: ...


def document_id(event_id: str) -> str:
    """Firestore-safe document ID (no '/', no reserved '__x__' names, bounded length)."""
    if _SAFE_DOC_ID.match(event_id):
        return event_id
    return "h-" + hashlib.sha256(event_id.encode()).hexdigest()


def decide(existing: dict | None, now: datetime, lease: timedelta) -> ClaimResult:
    if not existing:
        return ClaimResult.CLAIMED
    if existing.get("status") == DONE:
        return ClaimResult.DUPLICATE
    claimed_at = existing.get("claimed_at")
    if claimed_at is not None and now - claimed_at < lease:
        return ClaimResult.IN_PROGRESS
    return ClaimResult.CLAIMED


class InMemoryProcessedEventStore:
    """For tests and local development without Firestore."""

    def __init__(self, lease_seconds: int = 120) -> None:
        self._lease = timedelta(seconds=lease_seconds)
        self._records: dict[str, dict] = {}
        self._lock = threading.Lock()

    def claim(self, event_id: str, now: datetime) -> ClaimResult:
        with self._lock:
            result = decide(self._records.get(event_id), now, self._lease)
            if result == ClaimResult.CLAIMED:
                self._records[event_id] = {"status": PROCESSING, "claimed_at": now}
            return result

    def complete(self, event_id: str, now: datetime) -> None:
        with self._lock:
            self._records[event_id] = {"status": DONE, "completed_at": now}

    def release(self, event_id: str) -> None:
        with self._lock:
            self._records.pop(event_id, None)


class FirestoreProcessedEventStore:
    def __init__(
        self,
        project_id: str,
        database: str,
        collection: str = "processed_events",
        lease_seconds: int = 120,
        ttl_days: int = 30,
    ) -> None:
        from google.cloud import firestore  # lazy: only needed when Firestore is used

        self._firestore = firestore
        self._client = firestore.Client(project=project_id, database=database)
        self._collection = self._client.collection(collection)
        self._lease = timedelta(seconds=lease_seconds)
        self._ttl = timedelta(days=ttl_days)

    def claim(self, event_id: str, now: datetime) -> ClaimResult:
        ref = self._collection.document(document_id(event_id))

        @self._firestore.transactional
        def _claim(transaction) -> ClaimResult:
            snapshot = ref.get(transaction=transaction)
            result = decide(snapshot.to_dict() if snapshot.exists else None, now, self._lease)
            if result == ClaimResult.CLAIMED:
                transaction.set(
                    ref,
                    {
                        "event_id": event_id,
                        "status": PROCESSING,
                        "claimed_at": now,
                        "expire_at": now + self._ttl,
                    },
                )
            return result

        return _claim(self._client.transaction())

    def complete(self, event_id: str, now: datetime) -> None:
        self._collection.document(document_id(event_id)).update(
            {"status": DONE, "completed_at": now}
        )

    def release(self, event_id: str) -> None:
        self._collection.document(document_id(event_id)).delete()
