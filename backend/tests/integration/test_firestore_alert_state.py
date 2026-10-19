"""FirestoreAlertStateStore against the Firestore emulator."""

from datetime import UTC, datetime, timedelta

from alerting.state import FirestoreAlertStateStore
from tests.integration.conftest import PROJECT

T0 = datetime.now(UTC).replace(microsecond=0)


def test_claim_cooldown_rate_digest_records(firestore_emulator, unique):
    s = FirestoreAlertStateStore(PROJECT, "(default)")

    assert s.claim(f"a-{unique}", T0) is True
    assert s.claim(f"a-{unique}", T0) is False  # same event+channel: no second alert

    fid = f"f-{unique}"
    assert s.in_cooldown(fid, T0, timedelta(hours=6)) is False
    s.mark_alerted(fid, T0)
    assert s.in_cooldown(fid, T0 + timedelta(hours=1), timedelta(hours=6)) is True
    assert s.in_cooldown(fid, T0 + timedelta(hours=7), timedelta(hours=6)) is False

    channel = f"slack{unique}"
    assert [s.take_rate_token(channel, T0, 2) for _ in range(3)] == [True, True, False]

    s.queue_digest(fid, {"item": {"finding_id": fid}, "row": {"finding_id": fid}})
    drained = s.drain_digest()
    assert any(d["item"]["finding_id"] == fid for d in drained)
    assert all(d["item"]["finding_id"] != fid for d in s.drain_digest())

    s.record(f"r1-{unique}", {"finding_id": fid, "status": "SENT", "created_at": T0.isoformat()})
    s.record(f"r2-{unique}", {"finding_id": fid, "status": "SUPPRESSED",
                              "created_at": (T0 + timedelta(minutes=5)).isoformat()})
    assert [r["status"] for r in s.records_for(fid)] == ["SENT", "SUPPRESSED"]
    assert s.recent_records(500)[0]["created_at"] >= (T0 + timedelta(minutes=5)).isoformat()
