"""Remediation proposer: a Finding Sink listener in the analyzer (next to the Alert Manager).

For each finding that was created or reopened by THIS event and passes the remediation
policy, it records a PROPOSED remediation and asks the remediation service for a dry run.
The analyzer itself has no permission to change resources. Failures are logged, never
raised: proposing must not block or re-trigger event processing.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime

from remediation.dispatch import Dispatcher
from remediation.models import AuditEntry, RemediationRecord
from remediation.policy import RemediationPolicy, evaluate
from remediation.store import RemediationStore, remediation_id

logger = logging.getLogger(__name__)


class RemediationProposer:
    def __init__(
        self,
        store: RemediationStore,
        policy: RemediationPolicy,
        dispatcher: Dispatcher,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.store = store
        self.policy = policy
        self.dispatcher = dispatcher
        self._clock = clock

    def on_changes(self, event, changes) -> None:
        for c in changes:
            if c.kind not in ("created", "reopened"):
                continue
            try:
                self._propose(event, c.finding)
            except Exception:  # noqa: BLE001
                logger.exception(
                    "remediation proposal failed", extra={"finding_id": c.finding.finding_id}
                )

    def _propose(self, event, finding) -> None:
        decision = evaluate(finding, self.policy)
        if not decision.eligible:
            if decision.action:  # only log for rules that have an action at all
                logger.info(
                    "remediation not proposed",
                    extra={"finding_id": finding.finding_id, "reason": decision.reason()},
                )
            return
        now = self._clock()
        record = RemediationRecord(
            remediation_id=remediation_id(finding.finding_id, event.event_id),
            finding_id=finding.finding_id,
            rule_id=finding.rule_id,
            action=decision.action,
            resource=finding.resource,
            target=decision.target,
            policy_checks=decision.checks,
            event_time=event.event_time,
            detected_at=now,
            requested_at=now,
            synthetic=finding.synthetic,
            history=[
                AuditEntry(
                    at=now,
                    step="PROPOSED",
                    by="policy-engine",
                    detail=f"finding {finding.finding_id} {finding.rule_id} "
                    f"score {finding.risk_score}; all policy checks passed",
                )
            ],
        )
        if self.store.create(record):
            logger.info(
                "remediation proposed",
                extra={"remediation_id": record.remediation_id, "finding_id": finding.finding_id},
            )
        # Dispatch also when the record already existed: if a previous attempt crashed
        # between create and dispatch, this redelivery completes it (the service ignores
        # records that are past PROPOSED).
        self.dispatcher.dispatch(record.remediation_id)
