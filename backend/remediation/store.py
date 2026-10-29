"""Remediation record persistence: Firestore `remediations/{remediation_id}`.

`apply` is a transactional read-modify-write like FindingStore.apply; the update function
must be pure because Firestore may retry the transaction.
"""

import hashlib
import threading
from collections.abc import Callable
from typing import Protocol

from remediation.models import RemediationRecord

Update = Callable[[RemediationRecord | None], RemediationRecord | None]


def remediation_id(finding_id: str, trigger_event_id: str) -> str:
    """Deterministic: a redelivered event cannot create a second proposal."""
    return "rem-" + hashlib.sha256(f"{finding_id}|{trigger_event_id}".encode()).hexdigest()[:24]


class RemediationStore(Protocol):
    def create(self, record: RemediationRecord) -> bool: ...

    def apply(
        self, remediation_id: str, update: Update
    ) -> tuple[RemediationRecord | None, RemediationRecord | None]: ...

    def get(self, remediation_id: str) -> RemediationRecord | None: ...

    def by_finding(self, finding_id: str) -> list[RemediationRecord]: ...

    # Defined last: inside the class body the name `list` shadows the builtin afterwards.
    def list(self, limit: int = 200) -> list[RemediationRecord]: ...


class InMemoryRemediationStore:
    def __init__(self) -> None:
        self.records: dict[str, RemediationRecord] = {}
        self._lock = threading.Lock()

    def create(self, record):
        with self._lock:
            if record.remediation_id in self.records:
                return False
            self.records[record.remediation_id] = record
            return True

    def apply(self, remediation_id, update):
        with self._lock:
            before = self.records.get(remediation_id)
            after = update(before.model_copy(deep=True) if before else None)
            if after is not None:
                self.records[remediation_id] = after
            return before, after

    def get(self, remediation_id):
        return self.records.get(remediation_id)

    def by_finding(self, finding_id):
        items = [r for r in self.records.values() if r.finding_id == finding_id]
        return sorted(items, key=lambda r: r.requested_at, reverse=True)

    def list(self, limit=200):
        return sorted(self.records.values(), key=lambda r: r.requested_at, reverse=True)[:limit]


class FirestoreRemediationStore:
    def __init__(self, project_id: str, database: str) -> None:
        from google.api_core.exceptions import AlreadyExists
        from google.cloud import firestore

        self._firestore = firestore
        self._already_exists = AlreadyExists
        self._client = firestore.Client(project=project_id, database=database)
        self._col = self._client.collection("remediations")

    def create(self, record):
        try:
            self._col.document(record.remediation_id).create(record.model_dump())
            return True
        except self._already_exists:
            return False

    def apply(self, remediation_id, update):
        ref = self._col.document(remediation_id)

        @self._firestore.transactional
        def _tx(transaction):
            snap = ref.get(transaction=transaction)
            before = RemediationRecord.model_validate(snap.to_dict()) if snap.exists else None
            after = update(before.model_copy(deep=True) if before else None)
            if after is not None and after != before:
                transaction.set(ref, after.model_dump())
            return before, after

        return _tx(self._client.transaction())

    def get(self, remediation_id):
        snap = self._col.document(remediation_id).get()
        return RemediationRecord.model_validate(snap.to_dict()) if snap.exists else None

    def by_finding(self, finding_id):
        q = self._col.where(filter=self._firestore.FieldFilter("finding_id", "==", finding_id))
        items = [RemediationRecord.model_validate(d.to_dict()) for d in q.stream()]
        return sorted(items, key=lambda r: r.requested_at, reverse=True)

    def list(self, limit=200):
        q = self._col.order_by("requested_at", direction="DESCENDING").limit(limit)
        return [RemediationRecord.model_validate(d.to_dict()) for d in q.stream()]
