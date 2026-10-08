from datetime import UTC, datetime, timedelta

import pytest

from analyzer.dedup import ClaimResult, InMemoryProcessedEventStore, decide, document_id

T0 = datetime(2026, 10, 8, 9, 0, tzinfo=UTC)
LEASE = timedelta(seconds=120)


def test_decide_rules():
    assert decide(None, T0, LEASE) == ClaimResult.CLAIMED
    assert decide({"status": "DONE"}, T0, LEASE) == ClaimResult.DUPLICATE
    assert decide({"status": "PROCESSING", "claimed_at": T0}, T0 + timedelta(seconds=5), LEASE) == (
        ClaimResult.IN_PROGRESS
    )
    # an abandoned claim (worker died mid-way) can be taken over
    abandoned = {"status": "PROCESSING", "claimed_at": T0}
    assert decide(abandoned, T0 + LEASE, LEASE) == ClaimResult.CLAIMED


def test_in_memory_store_lifecycle():
    store = InMemoryProcessedEventStore(lease_seconds=120)
    assert store.claim("e1", T0) == ClaimResult.CLAIMED
    assert store.claim("e1", T0 + timedelta(seconds=1)) == ClaimResult.IN_PROGRESS
    store.complete("e1", T0 + timedelta(seconds=2))
    assert store.claim("e1", T0 + timedelta(seconds=3)) == ClaimResult.DUPLICATE


def test_release_allows_retry():
    store = InMemoryProcessedEventStore()
    store.claim("e1", T0)
    store.release("e1")
    assert store.claim("e1", T0 + timedelta(seconds=1)) == ClaimResult.CLAIMED


@pytest.mark.parametrize(
    ("event_id", "kept"),
    [
        ("al-4d67fc862f5a44d10d703751351667a3", True),
        ("syn-owner_grant-0123456789abcdef", True),
        ("a/b", False),  # '/' would create a sub-collection path
        ("__reserved__", False),
        ("x" * 600, False),
    ],
)
def test_document_id_is_firestore_safe(event_id, kept):
    doc_id = document_id(event_id)
    assert (doc_id == event_id) is kept
    assert "/" not in doc_id and len(doc_id) <= 500
