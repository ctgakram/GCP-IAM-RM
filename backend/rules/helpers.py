"""Shared helpers for reading rule inputs out of a NormalizedSecurityEvent."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from models.context import ResourceContext
from models.enums import ChangeType
from models.events import NormalizedSecurityEvent

ORG_LEVEL_KINDS = {"project", "folder", "organization"}


@dataclass(frozen=True)
class GrantedBinding:
    role: str
    member: str
    # True when the event only carried the full requested policy (no delta), so the
    # binding may already have existed before this change.
    inferred: bool


def granted_bindings(event: NormalizedSecurityEvent) -> list[GrantedBinding]:
    """Role/member pairs added by a policy change."""
    if event.change_type != ChangeType.POLICY_CHANGE:
        return []
    state = event.after_state or {}
    if state.get("delta_source") == "policyDelta":
        return [
            GrantedBinding(d["role"], d["member"], inferred=False)
            for d in state.get("binding_deltas") or []
            if d.get("action") == "ADD" and d.get("role") and d.get("member")
        ]
    # Full policies (no delta): every binding is evaluated. For an inventory snapshot that
    # means "this access exists now"; when it was granted is unknown.
    full = {"request_policy": "requested_bindings", "current_policy": "current_bindings"}
    if (key := full.get(state.get("delta_source"))) is not None:
        return [
            GrantedBinding(b["role"], m, inferred=True)
            for b in state.get(key) or []
            if b.get("role")
            for m in b.get("members") or []
        ]
    return []


def is_org_level_scope(event: NormalizedSecurityEvent, context: ResourceContext) -> bool:
    """True when a policy applies to a whole project/folder/organization."""
    if context.resource_kind in ORG_LEVEL_KINDS:
        return True
    return event.resource_name.startswith(("folders/", "organizations/"))


def pick(mapping: dict[str, Any] | None, *keys: str, default: Any = None) -> Any:
    """First present key (audit payloads use camelCase or snake_case depending on service)."""
    if not mapping:
        return default
    for key in keys:
        if key in mapping:
            return mapping[key]
    return default


def parse_time(value: Any) -> datetime | None:
    """ISO-8601 string or protobuf-style {"seconds": N} -> aware datetime."""
    if isinstance(value, dict) and "seconds" in value:
        return datetime.fromtimestamp(int(value["seconds"]), tz=UTC)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def binding_evidence(event, binding: GrantedBinding, member) -> dict[str, Any]:
    return {
        "role": binding.role,
        "member": binding.member,
        "member_kind": member.kind.value,
        "member_internal": member.internal,
        "granted_by": event.principal_email,
        "inferred_from_full_policy": binding.inferred,
        "event_id": event.event_id,
        "event_time": event.event_time.isoformat(),
    }
