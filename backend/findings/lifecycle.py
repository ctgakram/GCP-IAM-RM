"""Finding lifecycle (brief section 17): the only place status transitions are decided.

    OPEN ──ack──> ACKNOWLEDGED ──> REMEDIATION_PENDING ──> REMEDIATED
      │               │                     │                  │
      └──────────── state gone (system) ────┴──────────> RESOLVED
    RESOLVED / REMEDIATED ── same misconfiguration observed again ──> REOPENED
    any open state ──suppress──> SUPPRESSED ──unsuppress──> OPEN

Rules:
  * New observations of an open finding never change its status (an ACKNOWLEDGED finding
    stays acknowledged), they only refresh last_seen/score.
  * A closed finding (RESOLVED/REMEDIATED) that is observed again becomes REOPENED.
  * A SUPPRESSED finding stays suppressed when observed again (that is what suppression
    means), but last_seen/score are still updated, so nothing is lost.
"""

from models.enums import FindingStatus as S

OPEN_STATES = {S.OPEN, S.ACKNOWLEDGED, S.REMEDIATION_PENDING, S.REOPENED}
CLOSED_STATES = {S.RESOLVED, S.REMEDIATED}

ALLOWED: dict[S, set[S]] = {
    S.OPEN: {S.ACKNOWLEDGED, S.REMEDIATION_PENDING, S.SUPPRESSED, S.RESOLVED, S.REMEDIATED},
    S.REOPENED: {S.ACKNOWLEDGED, S.REMEDIATION_PENDING, S.SUPPRESSED, S.RESOLVED, S.REMEDIATED},
    S.ACKNOWLEDGED: {S.REMEDIATION_PENDING, S.SUPPRESSED, S.RESOLVED, S.REMEDIATED, S.OPEN},
    S.REMEDIATION_PENDING: {S.REMEDIATED, S.RESOLVED, S.ACKNOWLEDGED, S.OPEN},
    S.REMEDIATED: {S.REOPENED, S.RESOLVED},
    S.RESOLVED: {S.REOPENED},
    S.SUPPRESSED: {S.OPEN, S.RESOLVED},
}


class InvalidTransition(ValueError):
    pass


def check_transition(current: S, target: S) -> None:
    if target not in ALLOWED[current]:
        raise InvalidTransition(f"cannot move a finding from {current} to {target}")


def status_after_observation(current: S) -> S:
    """Status of an existing finding when the misconfiguration is observed again."""
    if current in CLOSED_STATES:
        return S.REOPENED
    return current
