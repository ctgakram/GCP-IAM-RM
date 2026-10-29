"""Remediation policy (brief sections 19 and 43): may this finding be remediated, and how?

The same checks run three times: when the analyzer proposes a remediation, when an admin
approves it (API), and again inside the remediation service right before acting. Nothing in
an incoming message is trusted; everything is re-read from the stored finding.
"""

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator

from findings.lifecycle import OPEN_STATES
from models.findings import Finding
from remediation.models import PolicyCheck

PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
_BUCKET = re.compile(r"^projects/_/buckets/([a-z0-9][a-z0-9._-]{1,220})$")


class RequiredLabel(BaseModel):
    key: str
    value: str


class ActionPolicy(BaseModel):
    action: str
    allowed_resource_patterns: list[str] = Field(min_length=1)
    required_label: RequiredLabel | None = None


class RemediationPolicy(BaseModel):
    require_approval: bool = True
    require_score_at_least: float = Field(ge=0, le=100)
    allowed_environments: list[str]
    allow_synthetic: bool = False
    actions: dict[str, ActionPolicy] = Field(default_factory=dict)

    @field_validator("require_approval")
    @classmethod
    def _approval_is_mandatory(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("require_approval must be true: remediation never runs unattended")
        return value


@lru_cache
def load_remediation_policy(config_dir: str) -> RemediationPolicy:
    data = yaml.safe_load((Path(config_dir) / "remediation.yaml").read_text(encoding="utf-8"))
    policy = RemediationPolicy.model_validate(data or {})
    unknown = {a.action for a in policy.actions.values()} - set(KNOWN_ACTIONS)
    if unknown:
        raise ValueError(f"unknown remediation actions in remediation.yaml: {sorted(unknown)}")
    return policy


# Predefined actions and the finding fields each one needs. The implementation lives in
# remediation/actions.py; this table is what the policy validates against.
KNOWN_ACTIONS = {"storage.remove_public_member"}


@dataclass(frozen=True)
class Decision:
    eligible: bool
    action: str | None
    target: dict
    checks: list[PolicyCheck]

    @property
    def failed(self) -> list[PolicyCheck]:
        return [c for c in self.checks if not c.passed]

    def reason(self) -> str:
        return "; ".join(f"{c.check}: {c.detail}" for c in self.failed) or "all checks passed"


def bucket_name(resource: str) -> str | None:
    m = _BUCKET.match(resource)
    return m.group(1) if m else None


def _target(finding: Finding) -> tuple[dict, str]:
    """Action parameters from the finding, or an explanation of why there are none."""
    bucket = bucket_name(finding.resource)
    member = finding.evidence.get("member") or finding.principal
    if not bucket:
        return {}, f"resource {finding.resource!r} is not a bucket"
    if member not in PUBLIC_MEMBERS:
        return {}, f"member {member!r} is not a public principal"
    role = finding.evidence.get("role")  # None for state-based findings: all roles
    return {"bucket": bucket, "member": member, "role": role}, ""


def evaluate(finding: Finding, policy: RemediationPolicy) -> Decision:
    checks: list[PolicyCheck] = []

    def check(name: str, passed: bool, detail: str) -> None:
        checks.append(PolicyCheck(check=name, passed=passed, detail=detail))

    rule = policy.actions.get(finding.rule_id)
    check(
        "rule_allowlisted",
        rule is not None,
        f"{finding.rule_id} {'has' if rule else 'has no'} predefined action",
    )
    check(
        "remediation_supported",
        finding.remediation_supported,
        "rule declares remediation support" if finding.remediation_supported else "not supported",
    )
    check("finding_open", finding.status in OPEN_STATES, f"status {finding.status.value}")
    check(
        "not_synthetic",
        policy.allow_synthetic or not finding.synthetic,
        "synthetic finding" if finding.synthetic else "real finding",
    )
    check(
        "risk_threshold",
        finding.risk_score >= policy.require_score_at_least,
        f"score {finding.risk_score} vs required {policy.require_score_at_least}",
    )
    check(
        "environment",
        (finding.environment or "unknown") in policy.allowed_environments,
        f"environment {finding.environment}",
    )

    target: dict = {}
    if rule is not None:
        target, why = _target(finding)
        check("target_parameters", bool(target), why or f"{target['member']} on {target['bucket']}")
        if target:
            allowed = any(fnmatchcase(target["bucket"], p) for p in rule.allowed_resource_patterns)
            check(
                "resource_allowlisted",
                allowed,
                f"bucket {target['bucket']} vs {rule.allowed_resource_patterns}",
            )
            if rule.required_label:
                target["required_label"] = rule.required_label.model_dump()

    eligible = all(c.passed for c in checks)
    return Decision(eligible, rule.action if rule else None, target, checks)
