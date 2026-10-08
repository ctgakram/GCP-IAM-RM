"""Turn the project's *current* state into NormalizedSecurityEvents.

Why: event-driven detection only sees changes recorded in Admin Activity audit logs.
In the lab (2026-10-08), enabling the Compute Engine API made Google create a default
network with SSH/RDP open to 0.0.0.0/0 and grant roles/editor to the default compute
service account, and none of that appeared in the project's audit logs. A periodic
or on-demand state scan closes that blind spot. It also provides real key-age data
for SA-001, which no single event can.

Each snapshot becomes an event with source=ASSET_INVENTORY and goes through the same
analyzer, enrichment and rules as audit-log events. The event ID is a hash of the
resource and its current content, so re-scanning unchanged state yields the same ID and
the analyzer acknowledges it as a duplicate. Only new or changed state is evaluated again.

Cloud Asset Inventory APIs used:
  * SearchAllIamPolicies (scope projects/<id>): every IAM policy in the project
  * ListAssets content_type=RESOURCE for compute Firewall and IAM ServiceAccountKey
"""

import hashlib
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from models.enums import ChangeType, EventSource, PrincipalType
from models.events import NormalizedSecurityEvent

FIREWALL_ASSET = "compute.googleapis.com/Firewall"
KEY_ASSET = "iam.googleapis.com/ServiceAccountKey"

_PROJECT = re.compile(r"^//cloudresourcemanager\.googleapis\.com/projects/([^/]+)$")
_BUCKET = re.compile(r"^//storage\.googleapis\.com/([^/]+)$")
_FIREWALL = re.compile(r"^//compute\.googleapis\.com/(projects/[^/]+/global/firewalls/[^/]+)$")
_SA = re.compile(r"^//iam\.googleapis\.com/(projects/[^/]+/serviceAccounts/[^/]+)$")
_KEY = re.compile(r"^//iam\.googleapis\.com/(projects/[^/]+/serviceAccounts/[^/]+/keys/[^/]+)$")


def translate_resource(
    asset_name: str, project_id: str, project_number: str
) -> tuple[str, str, str]:
    """CAI full resource name -> (audit-log style resource name, resource type, service)."""
    if m := _PROJECT.match(asset_name):
        ident = m.group(1)
        pid = project_id if ident in (project_id, project_number) else ident
        return f"projects/{pid}", "project", "cloudresourcemanager.googleapis.com"
    if m := _BUCKET.match(asset_name):
        return f"projects/_/buckets/{m.group(1)}", "gcs_bucket", "storage.googleapis.com"
    if m := _FIREWALL.match(asset_name):
        return m.group(1), "gce_firewall_rule", "compute.googleapis.com"
    if m := _KEY.match(asset_name):
        return m.group(1), "service_account", "iam.googleapis.com"
    if m := _SA.match(asset_name):
        return m.group(1), "service_account", "iam.googleapis.com"
    return asset_name.removeprefix("//"), "unknown", asset_name.removeprefix("//").split("/")[0]


def _event_id(resource: str, content: Any, epoch: str = "") -> str:
    canonical = json.dumps(content, sort_keys=True, default=str)
    digest = hashlib.sha256(f"{epoch}|{resource}|{canonical}".encode()).hexdigest()
    return "inv-" + digest[:32]


def _event(
    *,
    resource: str,
    resource_type: str,
    service: str,
    method: str,
    change_type: ChangeType,
    after_state: dict,
    project_id: str,
    scanned_at: datetime,
    asset_name: str,
    epoch: str = "",
) -> NormalizedSecurityEvent:
    return NormalizedSecurityEvent(
        event_id=_event_id(resource, after_state, epoch),
        source=EventSource.ASSET_INVENTORY,
        event_time=scanned_at,
        receive_time=scanned_at,
        service_name=service,
        method_name=method,
        principal_email=None,
        principal_type=PrincipalType.UNKNOWN,
        project_id=project_id,
        resource_name=resource,
        resource_type=resource_type,
        operation="snapshot",
        change_type=change_type,
        after_state=after_state,
        raw_event_reference=f"cai:{asset_name}",
    )


def iam_policy_events(
    results: Iterable[dict],
    project_id: str,
    project_number: str,
    scanned_at: datetime,
    epoch: str = "",
) -> list[NormalizedSecurityEvent]:
    """results: dicts with 'resource' and 'policy': {'bindings': [{'role', 'members'}]}."""
    events = []
    for r in results:
        bindings = sorted(
            (
                {"role": b.get("role"), "members": sorted(b.get("members") or [])}
                for b in (r.get("policy") or {}).get("bindings") or []
                if b.get("role")
            ),
            key=lambda b: b["role"],
        )
        if not bindings:
            continue
        resource, rtype, service = translate_resource(r["resource"], project_id, project_number)
        events.append(
            _event(
                resource=resource,
                resource_type=rtype,
                service=service,
                method="AssetInventory.IamPolicySnapshot",
                change_type=ChangeType.POLICY_CHANGE,
                after_state={"delta_source": "current_policy", "current_bindings": bindings},
                project_id=project_id,
                scanned_at=scanned_at,
                asset_name=r["resource"],
                epoch=epoch,
            )
        )
    return events


_FIREWALL_KEYS = (
    "name",
    "network",
    "direction",
    "priority",
    "disabled",
    "sourceRanges",
    "sourceTags",
    "allowed",
    "denied",
    "targetTags",
    "targetServiceAccounts",
)
_KEY_KEYS = (
    "name",
    "validAfterTime",
    "validBeforeTime",
    "keyAlgorithm",
    "keyOrigin",
    "keyType",
    "disabled",
)


def resource_events(
    assets: Iterable[dict],
    project_id: str,
    project_number: str,
    scanned_at: datetime,
    epoch: str = "",
) -> list[NormalizedSecurityEvent]:
    """assets: dicts with 'name', 'asset_type' and 'data' (the resource JSON)."""
    events = []
    for a in assets:
        data = a.get("data") or {}
        resource, rtype, service = translate_resource(a["name"], project_id, project_number)
        if a["asset_type"] == FIREWALL_ASSET:
            state = {"firewall": {k: data[k] for k in _FIREWALL_KEYS if k in data}}
            method = "AssetInventory.FirewallSnapshot"
        elif a["asset_type"] == KEY_ASSET:
            response = {k: data[k] for k in _KEY_KEYS if k in data}
            response.setdefault("name", resource)
            state = {"response": response}
            method = "AssetInventory.ServiceAccountKeySnapshot"
        else:
            continue
        events.append(
            _event(
                resource=resource,
                resource_type=rtype,
                service=service,
                method=method,
                change_type=ChangeType.OTHER,
                after_state=state,
                project_id=project_id,
                scanned_at=scanned_at,
                asset_name=a["name"],
                epoch=epoch,
            )
        )
    return events


def scan_project(
    project_id: str, project_number: str, epoch: str = ""
) -> list[NormalizedSecurityEvent]:
    """Query Cloud Asset Inventory (needs cloudasset.viewer) and build snapshot events."""
    from google.cloud import asset_v1
    from google.protobuf.json_format import MessageToDict

    client = asset_v1.AssetServiceClient()
    scanned_at = datetime.now(UTC)
    scope = f"projects/{project_id}"

    policies = [
        {
            "resource": r.resource,
            "policy": {
                "bindings": [
                    {"role": b.role, "members": list(b.members)} for b in r.policy.bindings
                ]
            },
        }
        for r in client.search_all_iam_policies(request={"scope": scope})
    ]
    assets = [
        {
            "name": a.name,
            "asset_type": a.asset_type,
            "data": MessageToDict(a.resource._pb.data),
        }
        for a in client.list_assets(
            request={
                "parent": scope,
                "asset_types": [FIREWALL_ASSET, KEY_ASSET],
                "content_type": asset_v1.ContentType.RESOURCE,
            }
        )
    ]
    return iam_policy_events(
        policies, project_id, project_number, scanned_at, epoch
    ) + resource_events(assets, project_id, project_number, scanned_at, epoch)
