"""Convert an Eventarc Cloud Audit Logs CloudEvent into a NormalizedSecurityEvent.

Eventarc delivers audit-log events in CloudEvents binary mode: ``ce-*`` HTTP headers
plus the Cloud Logging ``LogEntry`` as the JSON body. The audit record is in
``protoPayload`` (google.cloud.audit.AuditLog).

Shapes handled (observed in the lab project's real Admin Activity logs):

* Project IAM changes (``cloudresourcemanager.googleapis.com`` / ``SetIamPolicy``)
  carry the exact change in ``serviceData.policyDelta.bindingDeltas``.
* Some services (e.g. Pub/Sub, Artifact Registry ``SetIamPolicy``) log no delta, only
  the requested policy in ``request.policy.bindings``; the full requested bindings
  are kept so later phases can compare them with the current state.
* Failed operations (non-zero ``status.code``) change nothing and are ignored.
  Terraform's retries produced many such entries in the lab.

Only an allowlisted summary of each record is kept (brief section 10): enough for the
rules and research, without copying whole payloads or anything that could hold key material.
"""

import hashlib
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from models.enums import ChangeType, EventSource, PrincipalType
from models.events import NormalizedSecurityEvent

AUDIT_LOG_EVENT_TYPE = "google.cloud.audit.log.v1.written"
AUDIT_LOG_PAYLOAD_TYPE = "type.googleapis.com/google.cloud.audit.AuditLog"

MAX_BINDINGS_KEPT = 200

# Scalar response fields worth keeping (service accounts, keys, buckets). Anything
# not listed, including any private key material, is never copied.
_RESPONSE_FIELDS = (
    "name",
    "email",
    "unique_id",
    "key_algorithm",
    "key_origin",
    "key_type",
    "valid_after_time",
    "valid_before_time",
    "disabled",
)

# Firewall rule fields kept from Compute Engine firewall requests (for NET-001). Both
# camelCase and snake_case spellings are accepted; the request body is otherwise dropped.
_FIREWALL_FIELDS = (
    "name",
    "network",
    "direction",
    "priority",
    "disabled",
    "sourceRanges",
    "source_ranges",
    "sourceTags",
    "allowed",
    "denied",
    "targetTags",
    "target_tags",
    "targetServiceAccounts",
)

_PROJECT_FROM_LOG_NAME = re.compile(r"^projects/([^/]+)/logs/")
_FRACTION = re.compile(r"(\.\d{6})\d+")


class InvalidEvent(ValueError):
    """The request is not a well-formed Cloud Audit Logs event."""


class IgnoredEvent(Exception):
    """A valid event that is deliberately not forwarded (e.g. a failed operation)."""


def _dig(value: Any, *keys: str) -> Any:
    """Nested lookup that returns None instead of failing on missing or non-dict levels."""
    for key in keys:
        if not isinstance(value, Mapping):
            return None
        value = value.get(key)
    return value


def parse_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise InvalidEvent(f"missing or invalid {field}")
    # Cloud Logging uses up to nanosecond precision; datetime supports microseconds.
    text = _FRACTION.sub(r"\1", value.replace("Z", "+00:00"))
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise InvalidEvent(f"unparseable {field}: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def classify_principal(email: str | None) -> PrincipalType:
    if not email:
        return PrincipalType.UNKNOWN
    if email.endswith(".gserviceaccount.com"):
        return PrincipalType.SERVICE_ACCOUNT
    if "@" in email:
        return PrincipalType.USER
    return PrincipalType.UNKNOWN


def classify_change(method_name: str) -> ChangeType:
    method = method_name.lower()
    if "setiampolicy" in method or "setiampermissions" in method:
        return ChangeType.POLICY_CHANGE
    leaf = method.rsplit(".", 1)[-1]
    if leaf.startswith(("create", "insert")):
        return ChangeType.CREATE
    if leaf.startswith("delete"):
        return ChangeType.DELETE
    if leaf.startswith(("update", "patch")):
        return ChangeType.UPDATE
    return ChangeType.OTHER


def stable_event_id(log_name: str, insert_id: str, timestamp: str) -> str:
    """Deterministic ID per log entry, so redeliveries map to the same event."""
    digest = hashlib.sha256(f"{log_name}|{insert_id}|{timestamp}".encode()).hexdigest()
    return f"al-{digest[:32]}"


def _summarize_change(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    summary: dict[str, Any] = {}

    deltas = _dig(payload, "serviceData", "policyDelta", "bindingDeltas")
    if isinstance(deltas, list):
        summary["delta_source"] = "policyDelta"
        summary["binding_deltas"] = [
            {"action": d.get("action"), "role": d.get("role"), "member": d.get("member")}
            for d in deltas[:MAX_BINDINGS_KEPT]
            if isinstance(d, Mapping)
        ]
    else:
        bindings = _dig(payload, "request", "policy", "bindings")
        if isinstance(bindings, list):
            summary["delta_source"] = "request_policy"
            summary["requested_bindings"] = [
                {
                    "role": b.get("role"),
                    "members": [m for m in b.get("members") or [] if isinstance(m, str)],
                }
                for b in bindings[:MAX_BINDINGS_KEPT]
                if isinstance(b, Mapping)
            ]

    response = payload.get("response")
    if isinstance(response, Mapping):
        kept = {}
        for k in _RESPONSE_FIELDS:
            value = response.get(k)
            if isinstance(value, str | int | bool):
                kept[k] = value
            elif isinstance(value, Mapping) and isinstance(value.get("seconds"), int | str):
                # protobuf Timestamp {"seconds": N} -> ISO 8601, e.g. key valid_after_time
                kept[k] = datetime.fromtimestamp(int(value["seconds"]), tz=UTC).isoformat()
        if kept:
            summary["response"] = kept

    if payload.get("serviceName") == "compute.googleapis.com" and "firewalls" in str(
        payload.get("methodName", "")
    ):
        request = payload.get("request")
        if isinstance(request, Mapping):
            firewall = {k: request[k] for k in _FIREWALL_FIELDS if k in request}
            if firewall:
                summary["firewall"] = firewall

    return summary or None


def _operation_flags(body: Mapping[str, Any]) -> dict[str, Any] | None:
    """Long-running operations are logged as a first and a last entry."""
    operation = body.get("operation")
    if not isinstance(operation, Mapping):
        return None
    flags = {k: operation[k] for k in ("id", "first", "last") if k in operation}
    return flags or None


def parse_audit_log_event(
    headers: Mapping[str, str], body: Any, receive_time: datetime
) -> NormalizedSecurityEvent:
    event_type = headers.get("ce-type")
    if event_type != AUDIT_LOG_EVENT_TYPE:
        raise InvalidEvent(f"unsupported ce-type: {event_type!r}")
    if not isinstance(body, Mapping):
        raise InvalidEvent("body must be a JSON object")

    payload = body.get("protoPayload")
    if not isinstance(payload, Mapping):
        raise InvalidEvent("missing protoPayload")
    if payload.get("@type") not in (None, AUDIT_LOG_PAYLOAD_TYPE):  # Eventarc may omit @type
        raise InvalidEvent(f"unexpected protoPayload type: {payload.get('@type')!r}")

    status_code = _dig(payload, "status", "code")
    if status_code not in (0, None):
        raise IgnoredEvent(f"operation failed with status code {status_code}")

    service_name = payload.get("serviceName")
    method_name = payload.get("methodName")
    resource_name = payload.get("resourceName")
    for field, value in (
        ("serviceName", service_name),
        ("methodName", method_name),
        ("resourceName", resource_name),
    ):
        if not isinstance(value, str) or not value:
            raise InvalidEvent(f"missing protoPayload.{field}")

    log_name = body.get("logName")
    insert_id = body.get("insertId")
    raw_timestamp = body.get("timestamp")
    if not isinstance(log_name, str) or not isinstance(insert_id, str):
        raise InvalidEvent("missing logName or insertId")
    event_time = parse_timestamp(raw_timestamp, "timestamp")

    resource_type = _dig(body, "resource", "type")
    project_id = _dig(body, "resource", "labels", "project_id")
    if not isinstance(project_id, str) or not project_id:
        match = _PROJECT_FROM_LOG_NAME.match(log_name)
        project_id = match.group(1) if match else None

    principal_email = _dig(payload, "authenticationInfo", "principalEmail")
    if not isinstance(principal_email, str):
        principal_email = None

    after_state = _summarize_change(payload)
    if operation := _operation_flags(body):
        after_state = {**(after_state or {}), "operation": operation}

    try:
        return NormalizedSecurityEvent(
            event_id=stable_event_id(log_name, insert_id, raw_timestamp),
            source=EventSource.AUDIT_LOG,
            event_time=event_time,
            receive_time=receive_time,
            service_name=service_name,
            method_name=method_name,
            principal_email=principal_email,
            principal_type=classify_principal(principal_email),
            project_id=project_id,
            resource_name=resource_name,
            resource_type=resource_type if isinstance(resource_type, str) else None,
            operation=method_name.rsplit(".", 1)[-1],
            change_type=classify_change(method_name),
            before_state=None,  # previous state is reconciled via Cloud Asset Inventory later
            after_state=after_state,
            raw_event_reference=f"{log_name}#{insert_id}",
        )
    except ValueError as exc:  # pydantic.ValidationError subclasses ValueError
        raise InvalidEvent(f"event failed validation: {exc.__class__.__name__}") from exc
