"""Service-account key rules SA-001 and SA-002."""

import re
from collections.abc import Callable
from datetime import UTC, datetime

from models.context import ResourceContext
from models.events import NormalizedSecurityEvent
from rules.base import RuleMatch, SecurityRule
from rules.config import SecurityRulesConfig
from rules.helpers import parse_time, pick

_KEY_NAME = re.compile(r"serviceAccounts/([^/]+)/keys/([^/]+)$")
_SA_NAME = re.compile(r"serviceAccounts/([^/]+)$")
_KEY_METHODS = ("CreateServiceAccountKey", "UploadServiceAccountKey")


def _key_details(event: NormalizedSecurityEvent) -> tuple[str | None, str | None, dict]:
    """(service account, key id, response summary) from a key event."""
    response = (event.after_state or {}).get("response") or {}
    if m := _KEY_NAME.search(response.get("name", "")):
        return m.group(1), m.group(2), response
    if m := _SA_NAME.search(event.resource_name):
        return m.group(1), None, response
    return None, None, response


class ServiceAccountKeyTooOld(SecurityRule):
    rule_id = "SA-001"
    name = "Service account key older than the allowed age"
    description = "A user-managed service account key is older than the configured maximum age."

    def __init__(self, max_age_days: int, clock: Callable[[], datetime] | None = None) -> None:
        self.max_age_days = max_age_days
        self.clock = clock or (lambda: datetime.now(UTC))

    def applies(self, event, context):
        response = (event.after_state or {}).get("response") or {}
        return "valid_after_time" in response or "validAfterTime" in response

    def evaluate(self, event: NormalizedSecurityEvent, context: ResourceContext):
        sa, key_id, response = _key_details(event)
        if pick(response, "key_type", "keyType") == "SYSTEM_MANAGED":
            return []  # Google rotates system-managed keys itself
        created = parse_time(pick(response, "valid_after_time", "validAfterTime"))
        if created is None:
            return []
        age_days = (self.clock() - created).days
        if age_days <= self.max_age_days:
            return []
        return [
            RuleMatch(
                rule_id=self.rule_id,
                title=self.name,
                description=(
                    f"Key {key_id or '?'} of {sa or event.resource_name} is {age_days} days old "
                    f"(maximum {self.max_age_days})."
                ),
                principal=f"serviceAccount:{sa}" if sa else None,
                resource=event.resource_name,
                project=event.project_id,
                evidence={
                    "service_account": sa,
                    "key_id": key_id,
                    "key_created": created.isoformat(),
                    "age_days": age_days,
                    "max_age_days": self.max_age_days,
                    "event_id": event.event_id,
                },
                remediation_supported=True,
                match_key=f"{self.rule_id}|{sa}|{key_id}",
            )
        ]


class UnexpectedServiceAccountKey(SecurityRule):
    rule_id = "SA-002"
    name = "Unexpected service account key created"
    description = "A user-managed key was created for a service account not approved for keys."

    def __init__(self, config: SecurityRulesConfig) -> None:
        approved = config.service_account_keys.expected_key_service_accounts
        self.expected = {s.lower() for s in approved}

    def applies(self, event, context):
        return event.method_name.endswith(_KEY_METHODS)

    def evaluate(self, event, context):
        sa, key_id, _ = _key_details(event)
        if sa and sa.lower() in self.expected:
            return []
        return [
            RuleMatch(
                rule_id=self.rule_id,
                title=self.name,
                description=f"A user-managed key was created for {sa or event.resource_name}.",
                principal=f"serviceAccount:{sa}" if sa else None,
                resource=event.resource_name,
                project=event.project_id,
                evidence={
                    "service_account": sa,
                    "key_id": key_id,
                    "created_by": event.principal_email,
                    "method": event.method_name,
                    "event_id": event.event_id,
                    "event_time": event.event_time.isoformat(),
                },
                remediation_supported=True,
                match_key=f"{self.rule_id}|{sa}|{key_id or event.event_id}",
            )
        ]
