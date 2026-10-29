"""Remediation engine: the only code that changes a cloud resource (brief section 43).

`handle(remediation_id)` is called once per request message. The message carries ONLY the
record ID; what to do is decided from stored state:

    PROPOSED  -> dry run: re-check policy, read the live resource, record original and
                 intended state -> AWAITING_APPROVAL (or NOT_NEEDED / FAILED)
    APPROVED  -> re-check policy and approver, then
                 * execution switched off (REMEDIATION_ENABLED / DRY_RUN) -> BLOCKED
                 * otherwise run the predefined action, re-read and verify -> VERIFIED
                   (finding -> REMEDIATED) or FAILED
    anything else -> nothing to do (redelivery)

Every step is appended to the record's audit history and, when a run ends, written to
BigQuery remediation_history.
"""

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from findings.lifecycle import OPEN_STATES, InvalidTransition, check_transition
from models.enums import FindingStatus
from models.findings import StatusChange
from remediation.actions import ActionError, BucketIam, build_action
from remediation.models import AuditEntry, PolicyCheck, RemediationRecord
from remediation.models import RemediationStatus as R
from remediation.policy import Decision, RemediationPolicy, evaluate
from repositories.findings import FindingStore

logger = logging.getLogger(__name__)

ACTOR = "remediation-service"
LEASE = timedelta(minutes=5)
Clock = Callable[[], datetime]


class InProgress(Exception):
    """Another delivery holds the claim; the message should be redelivered later."""


class RemediationEngine:
    def __init__(
        self,
        store,
        findings: FindingStore,
        policy: RemediationPolicy,
        bucket_iam: BucketIam,
        can_execute: bool,
        admins: set[str],
        history_writer=None,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self.store = store
        self.findings = findings
        self.policy = policy
        self.bucket_iam = bucket_iam
        self.can_execute = can_execute
        self.admins = admins
        self._history = history_writer
        self._clock = clock

    # -- entry point -------------------------------------------------------------------------

    def handle(self, remediation_id: str) -> str:
        record = self._claim(remediation_id)
        if record is None:
            current = self.store.get(remediation_id)
            return current.status.value if current else "UNKNOWN"
        if record.status == R.DRY_RUNNING:
            final = self._dry_run(record)
        else:
            final = self._execute(record)
        self._write_history(final)
        return final.status.value

    # -- claim ---------------------------------------------------------------------------------

    def _claim(self, remediation_id: str) -> RemediationRecord | None:
        now = self._clock()
        claimed: list[RemediationRecord] = []
        busy: list[bool] = []

        def update(r):
            claimed.clear()
            busy.clear()
            if r is None:
                return None
            nxt = {R.PROPOSED: R.DRY_RUNNING, R.APPROVED: R.EXECUTING}.get(r.status)
            stale = r.claimed_at is None or now - r.claimed_at > LEASE
            if r.status in (R.DRY_RUNNING, R.EXECUTING):
                if not stale:
                    busy.append(True)
                    return r
                nxt = r.status  # abandoned claim: take it over
            if nxt is None:
                return r
            out = r.model_copy(
                update={
                    "status": nxt,
                    "claimed_at": now,
                    "history": [
                        *r.history,
                        AuditEntry(at=now, step=f"claimed for {nxt.value}", by=ACTOR),
                    ],
                }
            )
            claimed.append(out)
            return out

        self.store.apply(remediation_id, update)
        if busy:
            raise InProgress(remediation_id)
        return claimed[0] if claimed else None

    # -- dry run -------------------------------------------------------------------------------

    def _dry_run(self, record: RemediationRecord) -> RemediationRecord:
        now = self._clock()
        decision, finding = self._decide(record)
        if not decision.eligible:
            return self._finish(
                record,
                R.FAILED if finding is None else R.NOT_NEEDED,
                "policy no longer allows this remediation: " + decision.reason(),
                success=None,
                checks=decision.checks,
                dry_run_at=now,
            )
        try:
            outcome = build_action(record.action, self.bucket_iam).run(
                decision.target, execute=False
            )
        except ActionError as exc:
            return self._finish(
                record,
                R.FAILED,
                f"dry run failed: {exc}",
                success=False,
                checks=decision.checks,
                dry_run_at=now,
            )
        fields = {
            "original_state": outcome.original_state,
            "intended_state": outcome.intended_state,
            "rollback": outcome.rollback,
            "dry_run_at": now,
            "policy_checks": decision.checks,
        }
        if not outcome.needed:
            return self._finish(
                record,
                R.NOT_NEEDED,
                "resource is already in the secure state",
                success=None,
                **fields,
            )
        return self._finish(
            record,
            R.AWAITING_APPROVAL,
            "dry run complete: no change made; waiting for admin approval",
            success=None,
            terminal=False,
            **fields,
        )

    # -- execute -------------------------------------------------------------------------------

    def _execute(self, record: RemediationRecord) -> RemediationRecord:
        now = self._clock()
        if not record.approved_by or record.approved_by not in self.admins:
            return self._finish(
                record, R.BLOCKED, f"approver {record.approved_by!r} is not an admin", success=False
            )
        decision, finding = self._decide(record)
        if not decision.eligible:
            return self._finish(
                record,
                R.BLOCKED,
                "policy re-check failed: " + decision.reason(),
                success=False,
                checks=decision.checks,
            )
        if not self.can_execute:
            return self._finish(
                record,
                R.BLOCKED,
                "approved, but execution is switched off (REMEDIATION_ENABLED=false or "
                "DRY_RUN=true): no change made",
                success=False,
                checks=decision.checks,
            )

        self._set_finding(
            finding.finding_id,
            FindingStatus.REMEDIATION_PENDING,
            now,
            f"remediation {record.remediation_id} executing",
        )
        try:
            outcome = build_action(record.action, self.bucket_iam).run(
                decision.target, execute=True
            )
        except ActionError as exc:
            return self._finish(
                record,
                R.FAILED,
                f"action failed: {exc}",
                success=False,
                mode="EXECUTE",
                executed_at=now,
                checks=decision.checks,
            )
        done = self._clock()
        fields = {
            "mode": "EXECUTE",
            "original_state": outcome.original_state,
            "intended_state": outcome.intended_state,
            "resulting_state": outcome.resulting_state,
            "rollback": outcome.rollback,
            "executed_at": now,
            "policy_checks": decision.checks,
        }
        if not outcome.needed:
            return self._finish(
                record,
                R.NOT_NEEDED,
                "resource was already secure at execution",
                success=True,
                verified_at=done,
                **fields,
            )
        if not outcome.verified:
            return self._finish(
                record, R.FAILED, outcome.error or "verification failed", success=False, **fields
            )
        self._set_finding(
            finding.finding_id,
            FindingStatus.REMEDIATED,
            done,
            f"remediation {record.remediation_id} verified",
            remediated_at=done,
        )
        return self._finish(
            record,
            R.VERIFIED,
            "action executed and verified",
            success=True,
            verified_at=done,
            **fields,
        )

    # -- helpers -------------------------------------------------------------------------------

    def _decide(self, record: RemediationRecord):
        finding = self.findings.get(record.finding_id)
        if finding is None:
            return Decision(
                False,
                None,
                {},
                [PolicyCheck(check="finding_exists", passed=False, detail="finding not found")],
            ), None
        decision = evaluate(finding, self.policy)
        if decision.eligible and (
            decision.action != record.action
            or {k: decision.target.get(k) for k in ("bucket", "member", "role")}
            != {k: record.target.get(k) for k in ("bucket", "member", "role")}
        ):
            checks = [
                *decision.checks,
                PolicyCheck(
                    check="target_unchanged",
                    passed=False,
                    detail="finding no longer matches the approved target",
                ),
            ]
            return Decision(False, decision.action, decision.target, checks), finding
        return decision, finding

    def _set_finding(
        self,
        fid: str,
        status: FindingStatus,
        at: datetime,
        note: str,
        remediated_at: datetime | None = None,
    ) -> None:
        def update(f):
            if f is None:
                return None
            extra = {"remediated_at": remediated_at} if remediated_at else {}
            if f.status not in OPEN_STATES:
                # e.g. already RESOLVED by the audit-log event of this very change
                return f.model_copy(update=extra) if extra else f
            try:
                check_transition(f.status, status)
            except InvalidTransition:
                return f.model_copy(update=extra) if extra else f
            if f.status == status:
                return f
            return f.model_copy(
                update={
                    **extra,
                    "status": status,
                    "status_history": [
                        *f.status_history,
                        StatusChange(status=status, at=at, by=ACTOR, note=note),
                    ],
                }
            )

        try:
            self.findings.apply(fid, update)
        except Exception:  # noqa: BLE001 - the remediation record stays authoritative
            logger.exception("finding status update failed", extra={"finding_id": fid})

    def _finish(
        self,
        record: RemediationRecord,
        status: R,
        detail: str,
        success: bool | None,
        terminal: bool = True,
        checks=None,
        **fields,
    ) -> RemediationRecord:
        now = self._clock()
        entry = AuditEntry(at=now, step=status.value, by=ACTOR, detail=detail)
        update = {
            **fields,
            "status": status,
            "claimed_at": None,
            "history": [*record.history, entry],
        }
        if checks is not None:
            update["policy_checks"] = checks
        if terminal:
            update["success"] = success
            update["error"] = None if success or status == R.NOT_NEEDED else detail
        expected = record.status

        def apply(r):
            if r is None or r.status != expected:
                return r  # someone else changed it; keep theirs
            return r.model_copy(update=update)

        _, after = self.store.apply(record.remediation_id, apply)
        logger.info(
            "remediation " + status.value.lower(),
            extra={
                "remediation_id": record.remediation_id,
                "finding_id": record.finding_id,
                "action": record.action,
                "detail": detail,
            },
        )
        return after or record

    def _write_history(self, r: RemediationRecord) -> None:
        if not self._history or r.status in (R.DRY_RUNNING, R.EXECUTING):
            return
        try:
            self._history.write([history_row(r)])
        except Exception:  # noqa: BLE001 - Firestore holds the authoritative record
            logger.exception("remediation history write failed")


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def history_row(r: RemediationRecord) -> dict:
    """Row for BigQuery remediation_history (one per completed dry run / execution)."""

    def j(value):
        return json.dumps(value) if value is not None else None

    return {
        "remediation_id": r.remediation_id,
        "finding_id": r.finding_id,
        "rule_id": r.rule_id,
        "action": r.action,
        "mode": r.mode,
        "status": r.status.value,
        "initiated_by": r.initiated_by,
        "approved_by": r.approved_by,
        "original_state": j(r.original_state),
        "intended_state": j(r.intended_state),
        "resulting_state": j(r.resulting_state),
        "success": r.success,
        "error": r.error,
        "event_time": _iso(r.event_time),
        "requested_at": _iso(r.requested_at),
        "dry_run_at": _iso(r.dry_run_at),
        "approved_at": _iso(r.approved_at),
        "executed_at": _iso(r.executed_at),
        "verified_at": _iso(r.verified_at),
        "synthetic": r.synthetic,
        "recorded_at": datetime.now(UTC).isoformat(),
    }
