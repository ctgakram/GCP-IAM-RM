"""Finding Manager (brief section 14): turns scored rule matches into persistent findings.

Per processed event it:
  1. upserts one finding per scored match (create / refresh / reopen),
  2. resolves open findings whose misconfiguration the event shows is gone:
       * a policy change that REMOVEs a binding a finding is about,
       * a full current-policy snapshot (Asset Inventory) that no longer contains it,
       * a firewall write/snapshot that no longer exposes ports, or a firewall deletion,
  3. returns the changes, so history (BigQuery findings_history) can be appended.

Idempotency: every finding remembers the IDs of the last events applied to it, so a
redelivered event (e.g. after a downstream failure released the dedup claim) cannot
double-count occurrences or flip statuses twice.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from findings.lifecycle import OPEN_STATES, status_after_observation
from models.context import ResourceContext
from models.enums import ChangeType, EventSource, FindingStatus
from models.events import NormalizedSecurityEvent
from models.findings import Finding, RiskComponents, StatusChange
from repositories.findings import FindingStore
from risk.engine import ScoredMatch, finding_id

RECENT_EVENT_IDS = 20

# Rules whose match_key is "<rule>|<resource>|<member>|<role>", so a removed binding can
# be mapped back to the findings it caused.
BINDING_RULES = (
    "IAM-001",
    "IAM-002",
    "IAM-003",
    "IAM-004",
    "IAM-005",
    "STORAGE-001",
    "STORAGE-002",
)
# REMEDIATED is included: the audit log (or next scan) of a remediation independently
# confirms the misconfiguration is gone, which closes the finding as RESOLVED.
_RESOLVABLE = OPEN_STATES | {FindingStatus.SUPPRESSED, FindingStatus.REMEDIATED}

ChangeKind = Literal["created", "reopened", "rescored", "resolved"]


@dataclass(frozen=True)
class FindingChange:
    kind: ChangeKind
    finding: Finding
    event_id: str


class FindingManager:
    def __init__(self, store: FindingStore) -> None:
        self.store = store

    # -- public -------------------------------------------------------------------------------

    def record(
        self,
        event: NormalizedSecurityEvent,
        scored: list[ScoredMatch],
        context: ResourceContext | None = None,
    ) -> list[FindingChange]:
        changes: list[FindingChange] = []
        observed = set()
        for s in scored:
            observed.add(s.finding_id)
            if change := self._observe(event, s, context):
                changes.append(change)
        for fid, reason in self._resolution_candidates(event, observed):
            if change := self._resolve(event, fid, reason):
                changes.append(change)
        return changes

    # -- observe ------------------------------------------------------------------------------

    def _observe(
        self, event: NormalizedSecurityEvent, s: ScoredMatch, context: ResourceContext | None
    ) -> FindingChange | None:
        kind: list[ChangeKind] = []

        def update(existing: Finding | None) -> Finding | None:
            kind.clear()
            if existing and event.event_id in existing.recent_event_ids:
                return existing  # already applied (redelivery)
            if existing is None:
                kind.append("created")
                return _new_finding(event, s, context)
            status = status_after_observation(existing.status)
            history = list(existing.status_history)
            if status != existing.status:
                kind.append("reopened")
                history.append(
                    StatusChange(
                        status=status,
                        at=event.event_time,
                        by=event.event_id,
                        note="misconfiguration observed again",
                    )
                )
            elif existing.risk_score != s.assessment.risk_score:
                kind.append("rescored")
            return existing.model_copy(
                update={
                    **_risk_fields(s, context),
                    "status": status,
                    "status_history": history,
                    "last_seen": max(existing.last_seen, event.event_time),
                    "resolved_at": None
                    if status == FindingStatus.REOPENED
                    else existing.resolved_at,
                    "occurrence_count": existing.occurrence_count + 1,
                    "last_event_id": event.event_id,
                    "recent_event_ids": _push(existing.recent_event_ids, event.event_id),
                }
            )

        _, after = self.store.apply(s.finding_id, update)
        return FindingChange(kind[0], after, event.event_id) if kind and after else None

    # -- resolve ------------------------------------------------------------------------------

    def _resolution_candidates(
        self, event: NormalizedSecurityEvent, observed: set[str]
    ) -> list[tuple[str, str]]:
        state = event.after_state or {}
        resource = event.resource_name
        candidates: list[tuple[str, str]] = []

        if event.change_type == ChangeType.POLICY_CHANGE:
            for d in state.get("binding_deltas") or []:
                if d.get("action") == "REMOVE" and d.get("role") and d.get("member"):
                    for rule in BINDING_RULES:
                        key = f"{rule}|{resource}|{d['member']}|{d['role']}"
                        candidates.append(
                            (finding_id(key), f"binding {d['role']} for {d['member']} removed")
                        )

        if state.get("delta_source") == "current_policy":
            present = {
                (m, b.get("role"))
                for b in state.get("current_bindings") or []
                for m in b.get("members") or []
            }
            for f in self.store.by_resource(resource):
                pair = (f.evidence.get("member"), f.evidence.get("role"))
                if f.rule_id in BINDING_RULES and pair[0] and pair not in present:
                    candidates.append((f.finding_id, "binding no longer in the current policy"))

        is_firewall = (
            event.service_name == "compute.googleapis.com"
            and "firewall" in (event.resource_type or "") + event.resource_name
        )
        if is_firewall:
            key = finding_id(f"NET-001|{resource}")
            if event.method_name.endswith("firewalls.delete"):
                candidates.append((key, "firewall rule deleted"))
            elif state.get("firewall"):
                candidates.append((key, "firewall rule no longer exposes forbidden ports"))

        return [(fid, why) for fid, why in candidates if fid not in observed]

    def _resolve(
        self, event: NormalizedSecurityEvent, fid: str, reason: str
    ) -> FindingChange | None:
        changed = []

        def update(existing: Finding | None) -> Finding | None:
            changed.clear()
            if existing is None or existing.status not in _RESOLVABLE:
                return existing
            if event.event_id in existing.recent_event_ids:
                return existing
            changed.append(True)
            return existing.model_copy(
                update={
                    "status": FindingStatus.RESOLVED,
                    "resolved_at": event.event_time,
                    "status_history": [
                        *existing.status_history,
                        StatusChange(
                            status=FindingStatus.RESOLVED,
                            at=event.event_time,
                            by=event.event_id,
                            note=reason,
                        ),
                    ],
                    "last_event_id": event.event_id,
                    "recent_event_ids": _push(existing.recent_event_ids, event.event_id),
                }
            )

        _, after = self.store.apply(fid, update)
        return FindingChange("resolved", after, event.event_id) if changed and after else None


# -- helpers -----------------------------------------------------------------------------------


def _push(ids: list[str], new: str) -> list[str]:
    return [*ids, new][-RECENT_EVENT_IDS:]


def _risk_fields(s: ScoredMatch, context: ResourceContext | None) -> dict:
    a, m = s.assessment, s.match
    return {
        "environment": context.environment if context else None,
        "sensitivity": context.sensitivity if context else None,
        "title": m.rule_name or m.title,
        "description": m.description,
        "evidence": m.evidence,
        "severity": a.severity,
        "risk_score": a.risk_score,
        "baseline_score": a.baseline_score,
        "baseline_severity": a.baseline_severity,
        "risk_components": RiskComponents(**{k: c.value for k, c in a.components.items()}),
        "risk": a,
        "framework_mappings": m.framework_mappings,
        "recommended_action": m.recommended_action,
        "remediation_supported": m.remediation_supported,
    }


def _new_finding(
    event: NormalizedSecurityEvent, s: ScoredMatch, context: ResourceContext | None
) -> Finding:
    m = s.match
    when: datetime = event.event_time
    return Finding(
        finding_id=s.finding_id,
        rule_id=m.rule_id,
        principal=m.principal,
        resource=m.resource,
        project=m.project,
        match_key=m.match_key,
        status=FindingStatus.OPEN,
        status_history=[
            StatusChange(status=FindingStatus.OPEN, at=when, by=event.event_id, note="detected")
        ],
        first_seen=when,
        last_seen=when,
        occurrence_count=1,
        last_event_id=event.event_id,
        recent_event_ids=[event.event_id],
        detection_source=event.source.value,
        synthetic=event.source == EventSource.SYNTHETIC,
        **_risk_fields(s, context),
    )
