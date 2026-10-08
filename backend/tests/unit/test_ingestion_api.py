import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ingestion.main import app, get_publisher
from ingestion.parser import AUDIT_LOG_EVENT_TYPE

FIXTURES = Path(__file__).parent.parent / "fixtures" / "audit_logs"
HEADERS = {"ce-type": AUDIT_LOG_EVENT_TYPE, "ce-id": "42", "content-type": "application/json"}


class FakePublisher:
    def __init__(self, fail=False):
        self.fail = fail
        self.published = []

    def publish(self, event):
        if self.fail:
            raise TimeoutError("pubsub unavailable")
        self.published.append(event)
        return f"msg-{len(self.published)}"


@pytest.fixture
def publisher():
    fake = FakePublisher()
    app.dependency_overrides[get_publisher] = lambda: fake
    yield fake
    app.dependency_overrides.clear()


@pytest.fixture
def client():
    return TestClient(app)


def body(name):
    return (FIXTURES / f"{name}.json").read_text()


def test_valid_event_is_published(client, publisher):
    response = client.post("/", content=body("project_set_iam_policy"), headers=HEADERS)
    assert response.status_code == 200
    assert response.json()["status"] == "published"
    assert response.json()["message_id"] == "msg-1"
    assert len(publisher.published) == 1
    assert publisher.published[0].method_name == "SetIamPolicy"


def test_failed_operation_is_acked_but_not_published(client, publisher):
    response = client.post("/", content=body("project_set_iam_policy_failed"), headers=HEADERS)
    assert response.status_code == 200
    assert response.json()["status"] == "ignored"
    assert publisher.published == []


@pytest.mark.parametrize(
    ("content", "headers"),
    [
        ("{not json", HEADERS),
        (json.dumps({"hello": "world"}), HEADERS),
        (json.dumps([1, 2, 3]), HEADERS),
        (body("project_set_iam_policy"), {"content-type": "application/json"}),  # no ce-type
        ("x" * 2_000_001, HEADERS),
    ],
    ids=["not-json", "not-audit-log", "json-array", "missing-ce-type", "too-large"],
)
def test_invalid_requests_are_acked_and_rejected(client, publisher, content, headers):
    response = client.post("/", content=content, headers=headers)
    assert response.status_code == 200  # acked so Eventarc does not retry forever
    assert response.json()["status"] == "rejected"
    assert publisher.published == []


def test_publish_failure_returns_503_for_redelivery(client):
    app.dependency_overrides[get_publisher] = lambda: FakePublisher(fail=True)
    try:
        response = client.post("/", content=body("project_set_iam_policy"), headers=HEADERS)
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 503
    assert "pubsub" not in response.text  # internal error details are not leaked


def test_duplicate_delivery_keeps_the_same_event_id(client, publisher):
    for _ in range(2):
        client.post("/", content=body("project_set_iam_policy"), headers=HEADERS)
    ids = {e.event_id for e in publisher.published}
    assert len(publisher.published) == 2 and len(ids) == 1  # analyzer dedups on this ID


def test_only_post_is_accepted(client, publisher):
    assert client.get("/").status_code == 405
