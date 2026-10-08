"""Synthetic inputs for the risk-model experiments (brief sections 33 and 35).

Experiment 5 (context comparison): the SAME violation on a development asset and on a
production/high-sensitivity asset. The baseline score is identical by construction; the
question is whether the context-aware score differentiates them.

Experiment 6 (compound exposure): one violation with risk factors added step by step
(production asset -> external identity -> Owner granted by an external actor).

Development assets are recognised by the "*-dev" / "*-dev-*" naming patterns in
asset_classification.yaml (the lab itself is production; team decision D32).
"""

from dataclasses import dataclass

from models.events import NormalizedSecurityEvent
from synthetic.scenarios import ScenarioContext, generate


@dataclass(frozen=True)
class Case:
    name: str
    event: NormalizedSecurityEvent
    rule_id: str  # the finding whose score is compared


def _grant(
    event: NormalizedSecurityEvent,
    *,
    role: str,
    member: str,
    resource: str,
    actor: str | None = None,
) -> NormalizedSecurityEvent:
    update = {
        "resource_name": resource,
        "after_state": {
            "delta_source": "policyDelta",
            "binding_deltas": [{"action": "ADD", "role": role, "member": member}],
        },
    }
    if actor is not None:
        update["principal_email"] = actor
    return event.model_copy(update=update)


def experiment_5_pairs(project_id: str = "lab-project") -> list[tuple[Case, Case]]:
    ctx = ScenarioContext(project_id=project_id)
    sa = f"serviceAccount:app-runtime@{project_id}.iam.gserviceaccount.com"
    external = "user:contractor@external-partner.test"
    pairs = []

    bucket = generate("public_bucket", ctx)
    pairs.append(
        (
            Case(
                "public bucket / dev",
                _grant(
                    bucket,
                    role="roles/storage.objectViewer",
                    member="allUsers",
                    resource=f"projects/_/buckets/{project_id}-dev-scratch",
                ),
                "STORAGE-001",
            ),
            Case(
                "public bucket / prod customer data",
                _grant(
                    bucket,
                    role="roles/storage.objectViewer",
                    member="allUsers",
                    resource=f"projects/_/buckets/{project_id}-prod-customer-data",
                ),
                "STORAGE-001",
            ),
        )
    )

    project = generate("editor_grant", ctx)
    pairs.append(
        (
            Case(
                "Editor to internal SA / dev project",
                _grant(project, role="roles/editor", member=sa, resource="projects/lab-dev"),
                "IAM-002",
            ),
            Case(
                "Editor to internal SA / prod project",
                _grant(project, role="roles/editor", member=sa, resource=f"projects/{project_id}"),
                "IAM-002",
            ),
        )
    )
    pairs.append(
        (
            Case(
                "Owner to external user / dev project",
                _grant(project, role="roles/owner", member=external, resource="projects/lab-dev"),
                "IAM-001",
            ),
            Case(
                "Owner to external user / prod project",
                _grant(
                    project, role="roles/owner", member=external, resource=f"projects/{project_id}"
                ),
                "IAM-001",
            ),
        )
    )

    fw = generate("public_ssh_firewall", ctx)
    dev_fw = fw.model_copy(
        update={
            "resource_name": f"projects/{project_id}/global/firewalls/allow-ssh-dev",
            "after_state": {"firewall": {**fw.after_state["firewall"], "name": "allow-ssh-dev"}},
        }
    )
    pairs.append(
        (
            Case("SSH open to internet / dev firewall", dev_fw, "NET-001"),
            Case("SSH open to internet / prod firewall", fw, "NET-001"),
        )
    )
    return pairs


def experiment_6_ladder(project_id: str = "lab-project") -> list[Case]:
    ctx = ScenarioContext(project_id=project_id)
    base = generate("editor_grant", ctx)
    sa = f"serviceAccount:app-runtime@{project_id}.iam.gserviceaccount.com"
    external = "user:contractor@external-partner.test"
    internal_actor = f"deployer@{project_id}.iam.gserviceaccount.com"
    return [
        Case(
            "1 Editor, internal SA, dev project",
            _grant(
                base,
                role="roles/editor",
                member=sa,
                resource="projects/lab-dev",
                actor=internal_actor,
            ),
            "IAM-002",
        ),
        Case(
            "2 + production project",
            _grant(
                base,
                role="roles/editor",
                member=sa,
                resource=f"projects/{project_id}",
                actor=internal_actor,
            ),
            "IAM-002",
        ),
        Case(
            "3 + external identity",
            _grant(
                base,
                role="roles/editor",
                member=external,
                resource=f"projects/{project_id}",
                actor=internal_actor,
            ),
            "IAM-002",
        ),
        Case(
            "4 + Owner instead of Editor, by an external actor",
            _grant(
                base,
                role="roles/owner",
                member=external,
                resource=f"projects/{project_id}",
                actor="attacker@external-partner.test",
            ),
            "IAM-001",
        ),
    ]
