"""Scheduled replay of dead-lettered events (analyzer/replay.py, D83)."""

import pytest
from fastapi.testclient import TestClient

from analyzer.main import app, get_dead_letter_queue
from analyzer.replay import DeadLetter, replay_dead_letters
from common.config import get_settings
from synthetic.scenarios import generate


class FakeQueue:
    """Pull redelivers every unacknowledged message, like a real subscription."""

    def __init__(self, messages, fail_publish=False):
        self.messages = {m.message_id: m for m in messages}
        self.published: list[tuple[bytes, dict]] = []
        self.acked: list[str] = []
        self.fail_publish = fail_publish

    def pull(self, max_messages):
        return list(self.messages.values())[:max_messages]

    def publish(self, data, attributes):
        if self.fail_publish:
            raise RuntimeError("publish failed")
        self.published.append((data, attributes))

    def ack(self, ack_ids):
        self.acked += ack_ids
        self.messages = {k: m for k, m in self.messages.items() if m.ack_id not in ack_ids}


def letter(i, data=None, **attrs):
    data = data if data is not None else generate("owner_grant").model_dump_json().encode()
    base = {"event_id": f"e-{i}", "CloudPubSubDeadLetterSourceDeliveryCount": "5"}
    return DeadLetter(f"ack-{i}", f"m-{i}", data, {**base, **attrs})


def test_valid_events_are_republished_once_and_acked():
    q = FakeQueue([letter(1), letter(2)])
    assert replay_dead_letters(q) == {"replayed": 2}
    assert q.acked == ["ack-1", "ack-2"] and q.messages == {}
    attrs = q.published[0][1]
    assert attrs["replay_count"] == "1" and attrs["replayed_from"] == "dead-letter"
    assert attrs["event_id"] == "e-1"
    assert not any(k.startswith("CloudPubSubDeadLetter") for k in attrs)


def test_replay_count_is_incremented_and_capped():
    q = FakeQueue([letter(1, replay_count="2"), letter(2, replay_count="3"),
                   letter(3, replay_count="junk")])
    assert replay_dead_letters(q, max_replays=3) == {"replayed": 1, "kept_replay_limit": 2}
    assert q.published[0][1]["replay_count"] == "3"
    assert set(q.messages) == {"m-2", "m-3"}  # kept for a person to inspect


@pytest.mark.parametrize("data", [b"not json", b"{}", b'{"event_id": "x"}', b"\xff\xfe"])
def test_invalid_or_hostile_messages_are_never_replayed(data):
    q = FakeQueue([letter(1, data=data)])
    assert replay_dead_letters(q) == {"kept_invalid": 1}
    assert q.published == [] and q.acked == []


def test_failed_publish_keeps_the_message():
    q = FakeQueue([letter(1)], fail_publish=True)
    assert replay_dead_letters(q) == {"publish_failed": 1}
    assert q.acked == [] and "m-1" in q.messages


def test_dry_run_and_selection_change_nothing():
    q = FakeQueue([letter(1), letter(2)])
    assert replay_dead_letters(
        q, execute=False, select=lambda m: m.attributes["event_id"] == "e-1"
    ) == {"would_replay": 1, "skipped": 1}
    assert q.published == [] and q.acked == []


def test_pass_stops_when_only_seen_messages_return_and_honours_the_limit():
    q = FakeQueue([letter(i, data=b"bad") for i in range(5)])
    assert replay_dead_letters(q) == {"kept_invalid": 5}  # terminates although never acked
    q = FakeQueue([letter(i) for i in range(250)])
    assert replay_dead_letters(q, max_messages=120) == {"replayed": 120}


def test_endpoint_disabled_by_default_and_enabled_by_flag(monkeypatch):
    q = FakeQueue([letter(1)])
    app.dependency_overrides[get_dead_letter_queue] = lambda: q
    try:
        get_settings.cache_clear()
        client = TestClient(app)
        assert client.post("/dead-letters/replay").status_code == 404
        monkeypatch.setenv("DEAD_LETTER_REPLAY_ENABLED", "true")
        get_settings.cache_clear()
        r = client.post("/dead-letters/replay")
        assert r.status_code == 200 and r.json() == {"counts": {"replayed": 1}}
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
