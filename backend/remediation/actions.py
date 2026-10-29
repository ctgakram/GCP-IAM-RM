"""Predefined remediation actions. Nothing else can be executed.

storage.remove_public_member
    Removes ONE public principal (allUsers / allAuthenticatedUsers) from a bucket's IAM
    policy: from the finding's role, or from every role for state-based findings. Every
    other binding is left untouched. The write uses the policy etag read just before it,
    so a concurrent change makes the write fail instead of being overwritten.
    Rollback (manual, recorded): re-add the removed binding(s).
"""

from dataclasses import dataclass
from typing import Any, Protocol

from remediation.policy import PUBLIC_MEMBERS


class ActionError(Exception):
    """The action could not run (permission, precondition, missing resource...)."""


@dataclass
class BucketState:
    labels: dict[str, str]
    bindings: list[dict[str, Any]]  # [{"role": ..., "members": [...]}, ...]
    etag: str | None


class BucketIam(Protocol):
    def read(self, bucket: str) -> BucketState: ...

    def write(self, bucket: str, bindings: list[dict[str, Any]], etag: str | None) -> None: ...


@dataclass
class Outcome:
    original_state: dict
    intended_state: dict
    resulting_state: dict | None
    changed: bool
    needed: bool
    verified: bool | None
    rollback: dict | None
    error: str | None = None


def _roles_with(bindings, member: str, role: str | None) -> list[str]:
    return sorted(
        b["role"]
        for b in bindings
        if member in (b.get("members") or ())
        and (role is None or b["role"] == role)
        and not b.get("condition")  # conditional bindings are never touched
    )


def _without(bindings, member: str, roles: list[str]) -> list[dict]:
    out = []
    for b in bindings:
        if b["role"] in roles and not b.get("condition"):
            members = [m for m in b.get("members") or () if m != member]
            if members:
                out.append({**b, "members": members})
        else:
            out.append(b)
    return out


class RemoveBucketPublicMember:
    name = "storage.remove_public_member"

    def __init__(self, client: BucketIam) -> None:
        self._client = client

    def run(self, target: dict, execute: bool) -> Outcome:
        bucket, member, role = target["bucket"], target["member"], target.get("role")
        if member not in PUBLIC_MEMBERS:  # defence in depth: the policy already checked
            raise ActionError(f"refusing to remove non-public member {member!r}")
        try:
            before = self._client.read(bucket)
        except Exception as exc:  # noqa: BLE001 - recorded as the outcome
            raise ActionError(f"cannot read bucket {bucket}: {exc}") from exc

        label = target.get("required_label")
        if label and before.labels.get(label["key"]) != label["value"]:
            raise ActionError(
                f"bucket {bucket} does not carry the required label {label['key']}={label['value']}"
            )

        roles = _roles_with(before.bindings, member, role)
        original = {
            "bucket": bucket,
            "member": member,
            "roles_with_member": roles,
            "labels": before.labels,
        }
        intended = {
            "bucket": bucket,
            "remove_member": member,
            "from_roles": roles,
            "member_present_after": False,
        }
        rollback = (
            {
                "type": "manual",
                "commands": [
                    f"gcloud storage buckets add-iam-policy-binding gs://{bucket} "
                    f"--member={member} --role={r}"
                    for r in roles
                ],
            }
            if roles
            else None
        )
        if not roles:
            return Outcome(
                original, intended, None, changed=False, needed=False, verified=None, rollback=None
            )
        if not execute:
            return Outcome(
                original,
                intended,
                None,
                changed=False,
                needed=True,
                verified=None,
                rollback=rollback,
            )

        try:
            self._client.write(bucket, _without(before.bindings, member, roles), before.etag)
        except Exception as exc:  # noqa: BLE001
            raise ActionError(f"IAM policy update failed: {exc}") from exc

        try:
            after = self._client.read(bucket)
        except Exception as exc:  # noqa: BLE001
            return Outcome(
                original,
                intended,
                None,
                changed=True,
                needed=True,
                verified=False,
                rollback=rollback,
                error=f"verification read failed: {exc}",
            )
        remaining = _roles_with(after.bindings, member, role)
        resulting = {"bucket": bucket, "member": member, "roles_with_member": remaining}
        return Outcome(
            original,
            intended,
            resulting,
            changed=True,
            needed=True,
            verified=not remaining,
            rollback=rollback,
            error=None if not remaining else f"{member} still in {remaining}",
        )


class GcsBucketIam:
    """Cloud Storage implementation (needs storage.buckets.get/getIamPolicy/setIamPolicy)."""

    def __init__(self, project_id: str) -> None:
        from google.cloud import storage  # lazy: only needed in the lab

        self._client = storage.Client(project=project_id)

    def read(self, bucket: str) -> BucketState:
        b = self._client.get_bucket(bucket)
        policy = b.get_iam_policy(requested_policy_version=3)
        bindings = [
            {
                "role": x["role"],
                "members": sorted(x.get("members") or ()),
                **({"condition": x["condition"]} if x.get("condition") else {}),
            }
            for x in policy.bindings
        ]
        return BucketState(dict(b.labels or {}), bindings, policy.etag)

    def write(self, bucket: str, bindings: list[dict[str, Any]], etag: str | None) -> None:
        b = self._client.bucket(bucket)
        policy = b.get_iam_policy(requested_policy_version=3)
        if etag is not None and policy.etag != etag:
            raise ActionError("bucket IAM policy changed since it was read (etag mismatch)")
        policy.bindings = [
            {
                "role": x["role"],
                "members": set(x["members"]),
                **({"condition": x["condition"]} if x.get("condition") else {}),
            }
            for x in bindings
        ]
        b.set_iam_policy(policy)  # sends the etag: a concurrent change fails with 412


class InMemoryBucketIam:
    """Tests and the offline demo."""

    def __init__(self, buckets: dict[str, BucketState] | None = None) -> None:
        self.buckets = buckets or {}
        self.writes: list[tuple[str, list]] = []

    def read(self, bucket):
        if bucket not in self.buckets:
            raise LookupError(f"bucket {bucket} not found")
        s = self.buckets[bucket]
        return BucketState(dict(s.labels), [dict(b) for b in s.bindings], s.etag)

    def write(self, bucket, bindings, etag):
        s = self.buckets[bucket]
        if etag != s.etag:
            raise ActionError("etag mismatch")
        self.writes.append((bucket, bindings))
        n = int(s.etag or "0") + 1
        self.buckets[bucket] = BucketState(s.labels, bindings, str(n))


def build_action(name: str, bucket_iam: BucketIam):
    if name == RemoveBucketPublicMember.name:
        return RemoveBucketPublicMember(bucket_iam)
    raise ActionError(f"no predefined action named {name!r}")
