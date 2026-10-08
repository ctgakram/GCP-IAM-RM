"""Remediation service (Cloud Run, separate least-privilege identity).

Phase 0: health endpoint only. Remediation is disabled and dry-run by default.
Phase 9 adds the policy-controlled flow:
finding -> risk threshold -> policy -> allowlist -> authorization -> predefined
action -> verification -> remediation record. Events never choose the action.
"""

from common.app import create_service_app

app = create_service_app(
    service="remediation",
    title="Security Monitor - Remediation",
    description="Executes predefined, allowlisted remediation actions under policy control.",
)
