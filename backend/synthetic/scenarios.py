"""Synthetic scenarios that produce realistic NormalizedSecurityEvents.

Every event is marked ``source=SYNTHETIC`` and carries ``synthetic:<scenario>:<id>``
as its raw_event_reference, so it can never be mistaken for a real audit event.
The events go through exactly the same analyzer code as real ones (brief section 31),
which is what makes the experiments repeatable without changing real IAM.

The shapes mirror what the ingestion parser produces from real audit logs
(see backend/tests/fixtures/audit_logs).
"""

import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from models.enums import ChangeType, EventSource, PrincipalType
from models.events import NormalizedSecurityEvent

ADMIN = "lab-admin@example.test"


@dataclass(frozen=True)
class ScenarioContext:
    project_id: str = "lab-project"
    now: datetime = field(default_factory=lambda: datetime.now(UTC))


def _event(
    scenario: str,
    ctx: ScenarioContext,
    *,
    service_name: str,
    method_name: str,
    resource_name: str,
    resource_type: str,
    change_type: ChangeType,
    after_state: dict,
    principal_email: str = ADMIN,
    principal_type: PrincipalType = PrincipalType.USER,
    event_id: str | None = None,
) -> NormalizedSecurityEvent:
    event_id = event_id or f"syn-{scenario}-{uuid.uuid4().hex[:16]}"
    return NormalizedSecurityEvent(
        event_id=event_id,
        source=EventSource.SYNTHETIC,
        event_time=ctx.now,
        receive_time=ctx.now,
        service_name=service_name,
        method_name=method_name,
        principal_email=principal_email,
        principal_type=principal_type,
        project_id=ctx.project_id,
        resource_name=resource_name,
        resource_type=resource_type,
        operation=method_name.rsplit(".", 1)[-1],
        change_type=change_type,
        after_state=after_state,
        raw_event_reference=f"synthetic:{scenario}:{event_id}",
    )


def _project_grant(scenario: str, ctx: ScenarioContext, role: str, member: str, **kw):
    return _event(
        scenario,
        ctx,
        service_name="cloudresourcemanager.googleapis.com",
        method_name="SetIamPolicy",
        resource_name=f"projects/{ctx.project_id}",
        resource_type="project",
        change_type=ChangeType.POLICY_CHANGE,
        after_state={
            "delta_source": "policyDelta",
            "binding_deltas": [{"action": "ADD", "role": role, "member": member}],
        },
        **kw,
    )


def _bucket_grant(scenario: str, ctx: ScenarioContext, bucket: str, role: str, member: str, **kw):
    return _event(
        scenario,
        ctx,
        service_name="storage.googleapis.com",
        method_name="storage.setIamPermissions",
        resource_name=f"projects/_/buckets/{bucket}",
        resource_type="gcs_bucket",
        change_type=ChangeType.POLICY_CHANGE,
        after_state={
            "delta_source": "policyDelta",
            "binding_deltas": [{"action": "ADD", "role": role, "member": member}],
        },
        **kw,
    )


def owner_grant(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    return _project_grant("owner_grant", ctx, "roles/owner", "user:dev.user@example.test", **kw)


def editor_grant(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    member = f"serviceAccount:app-runtime@{ctx.project_id}.iam.gserviceaccount.com"
    return _project_grant("editor_grant", ctx, "roles/editor", member, **kw)


def public_bucket(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    bucket = f"{ctx.project_id}-public-test"
    return _bucket_grant(
        "public_bucket", ctx, bucket, "roles/storage.objectViewer", "allUsers", **kw
    )


def external_principal(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    member = "user:contractor@external-partner.test"
    return _project_grant("external_principal", ctx, "roles/editor", member, **kw)


def old_service_account_key(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    """An observation of an existing key (inventory-style read), not a creation."""
    sa = f"legacy-batch@{ctx.project_id}.iam.gserviceaccount.com"
    created = ctx.now - timedelta(days=120)
    return _event(
        "old_service_account_key",
        ctx,
        service_name="iam.googleapis.com",
        method_name="google.iam.admin.v1.GetServiceAccountKey",
        resource_name=f"projects/{ctx.project_id}/serviceAccounts/{sa}/keys/synthetic0001",
        resource_type="service_account",
        change_type=ChangeType.OTHER,
        after_state={
            "response": {
                "name": f"projects/{ctx.project_id}/serviceAccounts/{sa}/keys/synthetic0001",
                "valid_after_time": created.isoformat(),
                "key_type": "USER_MANAGED",
            }
        },
        **kw,
    )


def unexpected_key_creation(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    sa = f"app-runtime@{ctx.project_id}.iam.gserviceaccount.com"
    return _event(
        "unexpected_key_creation",
        ctx,
        service_name="iam.googleapis.com",
        method_name="google.iam.admin.v1.CreateServiceAccountKey",
        resource_name=f"projects/-/serviceAccounts/{sa}",
        resource_type="service_account",
        change_type=ChangeType.CREATE,
        after_state={
            "response": {
                "name": f"projects/{ctx.project_id}/serviceAccounts/{sa}/keys/synthetic0002",
                "valid_after_time": ctx.now.isoformat(),
                "key_type": "USER_MANAGED",
            }
        },
        **kw,
    )


def service_account_admin(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    member = f"serviceAccount:ci-runner@{ctx.project_id}.iam.gserviceaccount.com"
    return _project_grant(
        "service_account_admin", ctx, "roles/iam.serviceAccountTokenCreator", member, **kw
    )


def public_ssh_firewall(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    name = "allow-ssh-from-anywhere"
    return _event(
        "public_ssh_firewall",
        ctx,
        service_name="compute.googleapis.com",
        method_name="v1.compute.firewalls.insert",
        resource_name=f"projects/{ctx.project_id}/global/firewalls/{name}",
        resource_type="gce_firewall_rule",
        change_type=ChangeType.CREATE,
        after_state={
            "firewall": {
                "name": name,
                "network": f"projects/{ctx.project_id}/global/networks/default",
                "direction": "INGRESS",
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
            }
        },
        **kw,
    )


def benign_bucket_reader(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    """Negative control: an internal service account gets read access to one test bucket."""
    bucket = f"{ctx.project_id}-reports-test"
    member = f"serviceAccount:report-job@{ctx.project_id}.iam.gserviceaccount.com"
    return _bucket_grant(
        "benign_bucket_reader", ctx, bucket, "roles/storage.objectViewer", member, **kw
    )


def sensitive_resource_exposure(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    bucket = f"{ctx.project_id}-prod-customer-data"
    return _bucket_grant(
        "sensitive_resource_exposure",
        ctx,
        bucket,
        "roles/storage.objectViewer",
        "allAuthenticatedUsers",
        **kw,
    )


def broad_role_scope(ctx: ScenarioContext, **kw) -> NormalizedSecurityEvent:
    return _project_grant(
        "broad_role_scope", ctx, "roles/storage.admin", "group:data-team@example.test", **kw
    )


SCENARIOS: dict[str, Callable[..., NormalizedSecurityEvent]] = {
    "owner_grant": owner_grant,
    "editor_grant": editor_grant,
    "public_bucket": public_bucket,
    "external_principal": external_principal,
    "old_service_account_key": old_service_account_key,
    "sensitive_resource_exposure": sensitive_resource_exposure,
    "broad_role_scope": broad_role_scope,
    "unexpected_key_creation": unexpected_key_creation,
    "service_account_admin": service_account_admin,
    "public_ssh_firewall": public_ssh_firewall,
    "benign_bucket_reader": benign_bucket_reader,
}

# Ground-truth labels: the rules each scenario is EXPECTED to trigger, given the project's
# configuration (identities.yaml: example.test identities are external; the scenario's own
# project service accounts are internal). Used for detection-quality metrics (TP/FP/FN).
EXPECTED_RULES: dict[str, set[str]] = {
    "owner_grant": {"IAM-001", "IAM-004"},  # external user gets Owner
    "editor_grant": {"IAM-002"},  # internal service account gets Editor
    "public_bucket": {"STORAGE-001"},  # low-sensitivity test bucket made public
    "external_principal": {"IAM-002", "IAM-004"},  # external contractor gets Editor
    "old_service_account_key": {"SA-001"},
    "sensitive_resource_exposure": {"STORAGE-001", "STORAGE-002"},
    "broad_role_scope": {"IAM-003", "IAM-004"},  # project-wide storage.admin to an external group
    "unexpected_key_creation": {"SA-002"},
    "service_account_admin": {"IAM-005"},
    "public_ssh_firewall": {"NET-001"},
    "benign_bucket_reader": set(),  # negative control
}


def generate(scenario: str, ctx: ScenarioContext | None = None, **kw) -> NormalizedSecurityEvent:
    try:
        factory = SCENARIOS[scenario]
    except KeyError:
        choices = sorted(SCENARIOS)
        raise ValueError(f"unknown scenario {scenario!r}; choose from {choices}") from None
    return factory(ctx or ScenarioContext(), **kw)
