"""Remediation records (brief sections 3 and 19): one per proposed remediation of a finding.

Status flow:

    PROPOSED ──dry run──> AWAITING_APPROVAL ──approve──> APPROVED ──execute──> VERIFIED
        │                      │                            │                   (finding
        │                      └──reject──> REJECTED        ├──> BLOCKED         REMEDIATED)
        ├──> NOT_NEEDED (state already secure)              │    (execution disabled /
        └──> FAILED (dry run could not read the resource)   │     policy no longer passes)
                                                            └──> FAILED (action or
                                                                 verification failed)

DRY_RUNNING and EXECUTING are short-lived claim states (with a lease) that stop two
deliveries of the same request from acting twice.
"""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class RemediationStatus(StrEnum):
    PROPOSED = "PROPOSED"
    DRY_RUNNING = "DRY_RUNNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    NOT_NEEDED = "NOT_NEEDED"
    REJECTED = "REJECTED"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    VERIFIED = "VERIFIED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


TERMINAL = {
    RemediationStatus.NOT_NEEDED,
    RemediationStatus.REJECTED,
    RemediationStatus.VERIFIED,
    RemediationStatus.BLOCKED,
    RemediationStatus.FAILED,
}


class PolicyCheck(BaseModel):
    check: str
    passed: bool
    detail: str = ""


class AuditEntry(BaseModel):
    at: datetime
    step: str
    by: str  # "policy-engine", "remediation-service", or the approving user's email
    detail: str = ""


class RemediationRecord(BaseModel):
    remediation_id: str
    finding_id: str
    rule_id: str
    action: str
    resource: str
    target: dict[str, Any] = Field(default_factory=dict)  # parameters, from the finding

    status: RemediationStatus = RemediationStatus.PROPOSED
    mode: str = "DRY_RUN"  # DRY_RUN until an approved execution runs (EXECUTE)
    policy_checks: list[PolicyCheck] = Field(default_factory=list)

    initiated_by: str = "policy-engine"
    approved_by: str | None = None
    approval_note: str = ""

    original_state: dict[str, Any] | None = None
    intended_state: dict[str, Any] | None = None
    resulting_state: dict[str, Any] | None = None
    success: bool | None = None
    error: str | None = None
    rollback: dict[str, Any] | None = None  # how to undo (manual, recorded for audit)

    # Timeline (Experiment 7: detection -> remediation -> verified secure state)
    event_time: datetime | None = None  # the event that created/reopened the finding
    detected_at: datetime | None = None  # when the analyzer processed it
    requested_at: datetime
    dry_run_at: datetime | None = None
    approved_at: datetime | None = None
    executed_at: datetime | None = None
    verified_at: datetime | None = None
    claimed_at: datetime | None = None  # lease of DRY_RUNNING / EXECUTING

    history: list[AuditEntry] = Field(default_factory=list)
    synthetic: bool = False
