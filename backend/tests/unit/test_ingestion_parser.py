import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ingestion.parser import (
    AUDIT_LOG_EVENT_TYPE,
    IgnoredEvent,
    InvalidEvent,
    classify_change,
    classify_principal,
    parse_audit_log_event,
    parse_timestamp,
)
from models.enums import ChangeType, EventSource, PrincipalType

FIXTURES = Path(__file__).parent.parent / "fixtures" / "audit_logs"
HEADERS = {"ce-type": AUDIT_LOG_EVENT_TYPE, "ce-id": "1096434104173400"}
RECEIVED = datetime(2026, 10, 8, 7, 23, 26, 431369, tzinfo=UTC)


def load(name):
    return json.loads((FIXTURES / f"{name}.json").read_text())


def test_project_iam_change_is_normalized():
    event = parse_audit_log_event(HEADERS, load("project_set_iam_policy"), RECEIVED)

    assert event.source == EventSource.AUDIT_LOG
    assert event.service_name == "cloudresourcemanager.googleapis.com"
    assert event.method_name == "SetIamPolicy"
    assert event.resource_name == "projects/lab-project"
    assert event.resource_type == "project"
    assert event.project_id == "lab-project"
    assert event.principal_email == "admin@example.test"
    assert event.principal_type == PrincipalType.USER
    assert event.change_type == ChangeType.POLICY_CHANGE
    assert event.after_state["delta_source"] == "policyDelta"
    assert event.after_state["binding_deltas"] == [
        {"action": "ADD", "role": "roles/owner", "member": "user:outsider@external.test"}
    ]
    assert event.raw_event_reference.endswith("#pkwn2ad62zg")
    assert event.ingestion_latency_ms == pytest.approx(2500.0)


def test_event_id_is_deterministic_per_log_entry():
    body = load("project_set_iam_policy")
    first = parse_audit_log_event(HEADERS, body, RECEIVED)
    redelivered = parse_audit_log_event({**HEADERS, "ce-id": "other"}, body, datetime.now(UTC))
    assert first.event_id == redelivered.event_id
    assert first.event_id.startswith("al-")

    other = copy.deepcopy(body)
    other["insertId"] = "different"
    assert parse_audit_log_event(HEADERS, other, RECEIVED).event_id != first.event_id


def test_failed_operation_is_ignored():
    with pytest.raises(IgnoredEvent):
        parse_audit_log_event(HEADERS, load("project_set_iam_policy_failed"), RECEIVED)


def test_policy_without_delta_keeps_requested_bindings():
    event = parse_audit_log_event(HEADERS, load("pubsub_topic_set_iam_policy"), RECEIVED)
    assert event.principal_type == PrincipalType.SERVICE_ACCOUNT
    assert event.after_state["delta_source"] == "request_policy"
    assert event.after_state["requested_bindings"][0]["role"] == "roles/pubsub.publisher"


def test_key_material_is_never_copied():
    event = parse_audit_log_event(HEADERS, load("create_service_account_key"), RECEIVED)
    assert event.change_type == ChangeType.CREATE
    assert "FAKE-SHOULD-NEVER-BE-COPIED" not in event.model_dump_json()
    assert event.after_state["response"]["name"].endswith("/keys/abc123")
    # protobuf {"seconds": N} timestamps are kept as ISO 8601 for SA-001
    assert event.after_state["response"]["valid_after_time"].startswith("2026-10-")


def _firewall_body(request):
    body = load("project_set_iam_policy")
    body["protoPayload"].update(
        serviceName="compute.googleapis.com",
        methodName="v1.compute.firewalls.insert",
        resourceName="projects/lab-project/global/firewalls/allow-ssh",
        request=request,
    )
    body["protoPayload"].pop("serviceData")
    body["protoPayload"].pop("response")
    body["operation"] = {"id": "operation-1", "producer": "compute.googleapis.com", "first": True}
    return body


def test_firewall_definition_is_kept_for_net001():
    request = {
        "@type": "type.googleapis.com/compute.firewalls.insert",
        "name": "allow-ssh",
        "network": "projects/lab-project/global/networks/default",
        "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
        "description": "not kept",
    }
    event = parse_audit_log_event(HEADERS, _firewall_body(request), RECEIVED)
    fw = event.after_state["firewall"]
    assert fw["sourceRanges"] == ["0.0.0.0/0"] and fw["allowed"][0]["ports"] == ["22"]
    assert "description" not in fw and "@type" not in fw
    assert event.after_state["operation"] == {"id": "operation-1", "first": True}
    assert event.change_type == ChangeType.CREATE


@pytest.mark.parametrize(
    "headers",
    [{}, {"ce-type": "google.cloud.pubsub.topic.v1.messagePublished"}],
)
def test_wrong_or_missing_event_type_is_invalid(headers):
    with pytest.raises(InvalidEvent):
        parse_audit_log_event(headers, load("project_set_iam_policy"), RECEIVED)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.pop("protoPayload"),
        lambda b: b["protoPayload"].pop("methodName"),
        lambda b: b["protoPayload"].update(serviceName=123),
        lambda b: b.pop("insertId"),
        lambda b: b.update(timestamp="not-a-time"),
        lambda b: b["protoPayload"].update({"@type": "type.googleapis.com/Other"}),
        lambda b: b["protoPayload"].update(resourceName="x" * 5000),
    ],
)
def test_malformed_payloads_are_invalid(mutate):
    body = load("project_set_iam_policy")
    mutate(body)
    with pytest.raises(InvalidEvent):
        parse_audit_log_event(HEADERS, body, RECEIVED)


@pytest.mark.parametrize("body", [None, [], "text", 42])
def test_non_object_body_is_invalid(body):
    with pytest.raises(InvalidEvent):
        parse_audit_log_event(HEADERS, body, RECEIVED)


def test_odd_nested_types_do_not_crash():
    body = load("project_set_iam_policy")
    body["protoPayload"]["serviceData"] = {"policyDelta": None}
    body["protoPayload"]["status"] = "weird"
    body["resource"] = "not-a-dict"
    event = parse_audit_log_event(HEADERS, body, RECEIVED)
    assert event.project_id == "lab-project"  # recovered from logName
    assert event.after_state["delta_source"] == "request_policy"


def test_hostile_strings_are_kept_as_inert_data():
    body = load("project_set_iam_policy")
    body["protoPayload"]["resourceName"] = "projects/<script>alert(1)</script>"
    event = parse_audit_log_event(HEADERS, body, RECEIVED)
    assert event.resource_name == "projects/<script>alert(1)</script>"


def test_nanosecond_timestamps_are_supported():
    parsed = parse_timestamp("2026-10-08T07:23:25.473073108Z", "t")
    assert parsed == datetime(2026, 10, 8, 7, 23, 25, 473073, tzinfo=UTC)


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        ("svc@p.iam.gserviceaccount.com", PrincipalType.SERVICE_ACCOUNT),
        ("123@cloudbuild.gserviceaccount.com", PrincipalType.SERVICE_ACCOUNT),
        ("person@example.test", PrincipalType.USER),
        (None, PrincipalType.UNKNOWN),
        ("", PrincipalType.UNKNOWN),
    ],
)
def test_classify_principal(email, expected):
    assert classify_principal(email) == expected


@pytest.mark.parametrize(
    ("method", "expected"),
    [
        ("SetIamPolicy", ChangeType.POLICY_CHANGE),
        ("storage.setIamPermissions", ChangeType.POLICY_CHANGE),
        ("google.iam.admin.v1.CreateServiceAccountKey", ChangeType.CREATE),
        ("v1.compute.firewalls.insert", ChangeType.CREATE),
        ("google.iam.admin.v1.DeleteServiceAccountKey", ChangeType.DELETE),
        ("storage.buckets.update", ChangeType.UPDATE),
        ("google.longrunning.Operations.GetOperation", ChangeType.OTHER),
    ],
)
def test_classify_change(method, expected):
    assert classify_change(method) == expected
