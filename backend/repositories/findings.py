"""Finding and asset persistence (brief section 20).

Firestore collections:
  findings/{finding_id}    current state of each finding, incl. risk explanation and history
  assets/{asset_id}        latest known context of each resource seen by the analyzer

`apply` is a transactional read-modify-write: the update function receives the current
finding (or None) and returns the new one. It must be pure, because Firestore may retry
transactions.
"""

import hashlib
import threading
from collections.abc import Callable
from datetime import datetime
from typing import Protocol

from models.context import ResourceContext
from models.enums import FindingStatus
from models.findings import Finding

Update = Callable[[Finding | None], Finding | None]


def asset_id(resource: str) -> str:
    return "a-" + hashlib.sha256(resource.encode()).hexdigest()[:24]


class FindingStore(Protocol):
    def apply(self, finding_id: str, update: Update) -> tuple[Finding | None, Finding | None]: ...

    def get(self, finding_id: str) -> Finding | None: ...

    def by_resource(self, resource: str) -> list[Finding]: ...

    def upsert_asset(
        self, context: ResourceContext, project: str | None, seen: datetime
    ) -> None: ...

    def list_assets(self) -> list[dict]: ...

    # Defined last: inside the class body the name `list` shadows the builtin afterwards.
    def list(
        self, status: list[FindingStatus] | None = None, limit: int = 500
    ) -> list[Finding]: ...


class InMemoryFindingStore:
    def __init__(self) -> None:
        self.findings: dict[str, Finding] = {}
        self.assets: dict[str, dict] = {}
        self._lock = threading.Lock()

    def apply(self, finding_id, update):
        with self._lock:
            before = self.findings.get(finding_id)
            after = update(before.model_copy(deep=True) if before else None)
            if after is not None:
                self.findings[finding_id] = after
            return before, after

    def get(self, finding_id):
        return self.findings.get(finding_id)

    def by_resource(self, resource):
        return [f for f in self.findings.values() if f.resource == resource]

    def list(self, status=None, limit=500):
        items = [f for f in self.findings.values() if status is None or f.status in status]
        return sorted(items, key=lambda f: f.last_seen, reverse=True)[:limit]

    def upsert_asset(self, context, project, seen):
        with self._lock:
            self.assets[asset_id(context.resource_name)] = _asset_doc(context, project, seen)

    def list_assets(self):
        return list(self.assets.values())


def _asset_doc(context: ResourceContext, project: str | None, seen: datetime) -> dict:
    return {
        "resource": context.resource_name,
        "resource_kind": context.resource_kind,
        "short_name": context.short_name,
        "project": project,
        "environment": context.environment,
        "sensitivity": context.sensitivity,
        "data_classification": context.data_classification,
        "labels": context.labels,
        "public_access_prevention_enforced": context.public_access_prevention_enforced,
        "context_sources": context.sources,
        "last_seen": seen,
    }


class FirestoreFindingStore:
    def __init__(self, project_id: str, database: str) -> None:
        from google.cloud import firestore  # lazy: only needed when Firestore is used

        self._firestore = firestore
        self._client = firestore.Client(project=project_id, database=database)
        self._findings = self._client.collection("findings")
        self._assets = self._client.collection("assets")

    def apply(self, finding_id, update):
        ref = self._findings.document(finding_id)

        @self._firestore.transactional
        def _tx(transaction):
            snapshot = ref.get(transaction=transaction)
            before = Finding.model_validate(snapshot.to_dict()) if snapshot.exists else None
            after = update(before.model_copy(deep=True) if before else None)
            if after is not None and after != before:
                transaction.set(ref, after.model_dump())
            return before, after

        return _tx(self._client.transaction())

    def get(self, finding_id):
        snapshot = self._findings.document(finding_id).get()
        return Finding.model_validate(snapshot.to_dict()) if snapshot.exists else None

    def by_resource(self, resource):
        # Single-field equality query: served by Firestore's automatic index.
        query = self._findings.where(filter=self._firestore.FieldFilter("resource", "==", resource))
        return [Finding.model_validate(d.to_dict()) for d in query.stream()]

    def list(self, status=None, limit=500):
        query = self._findings
        if status:
            query = query.where(
                filter=self._firestore.FieldFilter("status", "in", [s.value for s in status])
            )
        docs = query.limit(limit).stream()
        items = [Finding.model_validate(d.to_dict()) for d in docs]
        return sorted(items, key=lambda f: f.last_seen, reverse=True)

    def upsert_asset(self, context, project, seen):
        self._assets.document(asset_id(context.resource_name)).set(
            _asset_doc(context, project, seen), merge=True
        )

    def list_assets(self):
        return [d.to_dict() for d in self._assets.stream()]
