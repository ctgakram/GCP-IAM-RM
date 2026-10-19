"""Alert state: idempotency, cooldown, rate limiting, digest queue, alert records.

Firestore collections:
  alert_claims/{alert_id}       one per (event, channel): a redelivered event cannot re-send
  alert_cooldown/{finding_id}   last time the finding was alerted (storm prevention)
  alert_rate/{channel}-{hour}   alerts sent per channel per hour (hard cap)
  alert_digest/{finding_id}     MEDIUM findings waiting for the next digest
  alerts/{record_id}            one record per finding per channel (dashboard timeline)
"""

import threading
from datetime import datetime, timedelta
from typing import Protocol


class AlertStateStore(Protocol):
    def claim(self, alert_id: str, now: datetime) -> bool: ...

    def in_cooldown(self, finding_id: str, now: datetime, cooldown: timedelta) -> bool: ...

    def mark_alerted(self, finding_id: str, now: datetime) -> None: ...

    def take_rate_token(self, channel: str, now: datetime, limit: int) -> bool: ...

    def queue_digest(self, finding_id: str, data: dict) -> None: ...

    def drain_digest(self) -> list[dict]: ...

    def record(self, record_id: str, data: dict) -> None: ...

    def records_for(self, finding_id: str) -> list[dict]: ...

    def recent_records(self, limit: int) -> list[dict]: ...


def _hour_key(channel: str, now: datetime) -> str:
    return f"{channel}-{now.strftime('%Y%m%d%H')}"


class InMemoryAlertStateStore:
    def __init__(self) -> None:
        self.claims: set[str] = set()
        self.cooldown: dict[str, datetime] = {}
        self.rate: dict[str, int] = {}
        self.digest: dict[str, dict] = {}
        self.records: dict[str, dict] = {}
        self._lock = threading.Lock()

    def claim(self, alert_id, now):
        with self._lock:
            if alert_id in self.claims:
                return False
            self.claims.add(alert_id)
            return True

    def in_cooldown(self, finding_id, now, cooldown):
        last = self.cooldown.get(finding_id)
        return last is not None and now - last < cooldown

    def mark_alerted(self, finding_id, now):
        self.cooldown[finding_id] = now

    def take_rate_token(self, channel, now, limit):
        with self._lock:
            key = _hour_key(channel, now)
            if self.rate.get(key, 0) >= limit:
                return False
            self.rate[key] = self.rate.get(key, 0) + 1
            return True

    def queue_digest(self, finding_id, data):
        self.digest[finding_id] = data

    def drain_digest(self):
        with self._lock:
            items, self.digest = list(self.digest.values()), {}
            return items

    def record(self, record_id, data):
        self.records[record_id] = data

    def records_for(self, finding_id):
        return sorted(
            (r for r in self.records.values() if r["finding_id"] == finding_id),
            key=lambda r: r["created_at"],
        )

    def recent_records(self, limit):
        return sorted(self.records.values(), key=lambda r: r["created_at"], reverse=True)[:limit]


class FirestoreAlertStateStore:
    def __init__(self, project_id: str, database: str) -> None:
        from google.cloud import firestore

        self._fs = firestore
        self._db = firestore.Client(project=project_id, database=database)

    def claim(self, alert_id, now):
        from google.api_core.exceptions import AlreadyExists, Conflict

        try:
            self._db.collection("alert_claims").document(alert_id).create(
                {"claimed_at": now, "expire_at": now + timedelta(days=30)}
            )
            return True
        except (AlreadyExists, Conflict):
            return False

    def in_cooldown(self, finding_id, now, cooldown):
        snap = self._db.collection("alert_cooldown").document(finding_id).get()
        last = snap.to_dict().get("last_alerted_at") if snap.exists else None
        return last is not None and now - last < cooldown

    def mark_alerted(self, finding_id, now):
        self._db.collection("alert_cooldown").document(finding_id).set(
            {"last_alerted_at": now, "expire_at": now + timedelta(days=30)}
        )

    def take_rate_token(self, channel, now, limit):
        ref = self._db.collection("alert_rate").document(_hour_key(channel, now))

        @self._fs.transactional
        def _take(tx):
            snap = ref.get(transaction=tx)
            count = (snap.to_dict() or {}).get("count", 0) if snap.exists else 0
            if count >= limit:
                return False
            tx.set(ref, {"count": count + 1, "expire_at": now + timedelta(days=2)})
            return True

        return _take(self._db.transaction())

    def queue_digest(self, finding_id, data):
        self._db.collection("alert_digest").document(finding_id).set(data)

    def drain_digest(self):
        items = []
        for doc in self._db.collection("alert_digest").stream():
            items.append(doc.to_dict())
            doc.reference.delete()
        return items

    def record(self, record_id, data):
        self._db.collection("alerts").document(record_id).set(data)

    def records_for(self, finding_id):
        query = self._db.collection("alerts").where(
            filter=self._fs.FieldFilter("finding_id", "==", finding_id)
        )
        return sorted((d.to_dict() for d in query.stream()), key=lambda r: r["created_at"])

    def recent_records(self, limit):
        query = (
            self._db.collection("alerts")
            .order_by("created_at", direction=self._fs.Query.DESCENDING)
            .limit(limit)
        )
        return [d.to_dict() for d in query.stream()]
