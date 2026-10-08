from datetime import UTC, datetime, timedelta

from analyzer.dedup import ClaimResult, FirestoreProcessedEventStore, document_id
from tests.integration.conftest import PROJECT

T0 = datetime.now(UTC).replace(microsecond=0)


def store(lease_seconds=120):
    return FirestoreProcessedEventStore(PROJECT, "(default)", lease_seconds=lease_seconds)


def test_claim_complete_duplicate(firestore_emulator, unique):
    s = store()
    event_id = f"it-{unique}"
    assert s.claim(event_id, T0) == ClaimResult.CLAIMED
    assert s.claim(event_id, T0 + timedelta(seconds=1)) == ClaimResult.IN_PROGRESS
    s.complete(event_id, T0 + timedelta(seconds=2))
    assert s.claim(event_id, T0 + timedelta(seconds=3)) == ClaimResult.DUPLICATE


def test_release_and_abandoned_claim_takeover(firestore_emulator, unique):
    s = store(lease_seconds=30)
    released, abandoned = f"it-rel-{unique}", f"it-aband-{unique}"

    s.claim(released, T0)
    s.release(released)
    assert s.claim(released, T0 + timedelta(seconds=1)) == ClaimResult.CLAIMED

    s.claim(abandoned, T0)
    assert s.claim(abandoned, T0 + timedelta(seconds=31)) == ClaimResult.CLAIMED


def test_document_carries_ttl_field(firestore_emulator, unique):
    from google.cloud import firestore

    s = store()
    event_id = f"it-ttl-{unique}"
    s.claim(event_id, T0)
    doc = firestore.Client(project=PROJECT).collection("processed_events").document(
        document_id(event_id)
    )
    data = doc.get().to_dict()
    assert data["status"] == "PROCESSING"
    assert data["expire_at"] - data["claimed_at"] == timedelta(days=30)


def test_unsafe_event_id_is_stored_under_hashed_document_id(firestore_emulator, unique):
    s = store()
    event_id = f"weird/{unique}"
    assert s.claim(event_id, T0) == ClaimResult.CLAIMED
    s.complete(event_id, T0)
    assert s.claim(event_id, T0) == ClaimResult.DUPLICATE
