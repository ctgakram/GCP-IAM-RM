import base64
import json

import pytest
from fastapi.testclient import TestClient

from analyzer.dedup import InMemoryProcessedEventStore
from analyzer.main import app, get_processor
from analyzer.processor import EventProcessor
from analyzer.sinks import InMemoryEventSink
from synthetic.scenarios import generate


class FailingSink:
    def write(self, result):
        raise RuntimeError("bigquery unavailable")


def envelope(data: bytes, message_id="m-1", attempt=1):
    return {
        "message": {
            "data": base64.b64encode(data).decode(),
            "messageId": message_id,
            "publishTime": "2026-10-08T09:00:00.500Z",
            "attributes": {"source": "SYNTHETIC"},
        },
        "subscription": "projects/lab-project/subscriptions/security-events-analyzer",
        "deliveryAttempt": attempt,
    }


def event_envelope(event, **kw):
    return envelope(event.model_dump_json().encode(), **kw)


@pytest.fixture
def sink():
    return InMemoryEventSink()


@pytest.fixture
def client(sink):
    processor = EventProcessor(InMemoryProcessedEventStore(), [sink])
    app.dependency_overrides[get_processor] = lambda: processor
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_event_is_processed_and_stored(client, sink):
    event = generate("owner_grant")
    response = client.post("/", json=event_envelope(event))
    assert response.status_code == 200
    assert response.json()["status"] == "processed"
    assert response.json()["event_id"] == event.event_id
    assert [r["event_id"] for r in sink.rows] == [event.event_id]
    assert sink.rows[0]["source"] == "SYNTHETIC"


def test_full_pipeline_runs_rules_and_records_matches(sink):
    """The real enrichment + rule engine wired into the processor (no GCP calls)."""
    from common.config import Settings
    from rules.config import load_platform_config
    from rules.engine import build_rule_engine
    from services.context import AssetClassifier, ContextEnricher
    from synthetic.scenarios import ScenarioContext

    settings = Settings(gcp_project_id="lab-project", gcp_project_number="1")
    config = load_platform_config(settings.config_dir)
    processor = EventProcessor(
        InMemoryProcessedEventStore(), [sink],
        enricher=ContextEnricher(AssetClassifier(config.assets)),
        rules=build_rule_engine(settings, config),
    )
    app.dependency_overrides[get_processor] = lambda: processor
    try:
        event = generate("sensitive_resource_exposure", ScenarioContext(project_id="lab-project"))
        response = TestClient(app).post("/", json=event_envelope(event))
    finally:
        app.dependency_overrides.clear()
    assert response.json()["matched_rules"] == ["STORAGE-001", "STORAGE-002"]
    assert sink.rows[0]["matched_rules"] == ["STORAGE-001", "STORAGE-002"]
    assert sink.results[0].context.sensitivity == "critical"


def test_duplicate_delivery_is_acked_but_not_stored_twice(client, sink):
    event = generate("editor_grant")
    first = client.post("/", json=event_envelope(event, message_id="m-1"))
    # Pub/Sub redelivery and a re-published duplicate both carry the same event_id
    second = client.post("/", json=event_envelope(event, message_id="m-1", attempt=2))
    third = client.post("/", json=event_envelope(event, message_id="m-2"))
    assert first.json()["status"] == "processed"
    assert second.status_code == 200 and second.json()["status"] == "duplicate"
    assert third.status_code == 200 and third.json()["status"] == "duplicate"
    assert len(sink.rows) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"message": {"data": base64.b64encode(b'{"not": "an event"}').decode(), "messageId": "x"}},
        {"message": {"data": "%%%not-base64%%%", "messageId": "x"}},
        {"message": {"data": base64.b64encode(b"\xff\xfe").decode(), "messageId": "x"}},
        {"no": "envelope"},
        [],
    ],
    ids=["not-an-event", "bad-base64", "not-utf8", "no-envelope", "array"],
)
def test_malformed_messages_are_negatively_acked(client, sink, body):
    response = client.post("/", json=body)
    assert response.status_code == 400  # retried by Pub/Sub, then dead-lettered
    assert sink.rows == []


def test_non_json_body_is_rejected(client):
    response = client.post("/", content=b"{oops", headers={"content-type": "application/json"})
    assert response.status_code == 400


def test_processing_failure_is_retried_and_claim_released():
    store = InMemoryProcessedEventStore()
    good_sink = InMemoryEventSink()
    event = generate("public_bucket")

    app.dependency_overrides[get_processor] = lambda: EventProcessor(store, [FailingSink()])
    try:
        failed = TestClient(app).post("/", json=event_envelope(event))
    finally:
        app.dependency_overrides.clear()
    assert failed.status_code == 500
    assert "bigquery" not in failed.text  # no internal details leaked

    # the redelivery succeeds because the failed attempt released its claim
    app.dependency_overrides[get_processor] = lambda: EventProcessor(store, [good_sink])
    try:
        retried = TestClient(app).post("/", json=event_envelope(event, attempt=2))
    finally:
        app.dependency_overrides.clear()
    assert retried.json()["status"] == "processed"
    assert len(good_sink.rows) == 1


def test_concurrent_delivery_gets_409():
    store = InMemoryProcessedEventStore()
    event = generate("broad_role_scope")
    from datetime import UTC, datetime

    store.claim(event.event_id, datetime.now(UTC))  # another worker holds the claim
    app.dependency_overrides[get_processor] = lambda: EventProcessor(store, [InMemoryEventSink()])
    try:
        response = TestClient(app).post("/", json=event_envelope(event))
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 409


def test_real_ingestion_output_is_accepted(client, sink):
    """The analyzer accepts exactly what the ingestion service publishes."""
    from datetime import UTC, datetime
    from pathlib import Path

    from ingestion.parser import AUDIT_LOG_EVENT_TYPE, parse_audit_log_event

    fixtures = Path(__file__).parent.parent / "fixtures" / "audit_logs"
    fixture = fixtures / "project_set_iam_policy.json"
    event = parse_audit_log_event(
        {"ce-type": AUDIT_LOG_EVENT_TYPE}, json.loads(fixture.read_text()), datetime.now(UTC)
    )
    response = client.post("/", json=event_envelope(event))
    assert response.json()["status"] == "processed"
    assert sink.rows[0]["source"] == "AUDIT_LOG"
