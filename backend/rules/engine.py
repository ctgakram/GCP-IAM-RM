"""Rule engine: runs every applicable rule and attaches rule metadata.

A failing rule is logged with its rule ID and skipped. One defective rule must not
stop the others or block the pipeline; the error is visible in the logs, not swallowed.
"""

import logging

from common.config import Settings
from models.context import ResourceContext
from models.enums import Severity
from models.events import NormalizedSecurityEvent
from rules.base import RuleMatch, SecurityRule
from rules.config import FrameworkMappingsConfig, PlatformConfig
from rules.iam import (
    BroadRoleAtBroadScope,
    EditorRoleGranted,
    ExternalPrincipalPrivileged,
    OwnerRoleGranted,
    ServiceAccountExcessivePermissions,
)
from rules.network import InternetExposedPort
from rules.service_accounts import ServiceAccountKeyTooOld, UnexpectedServiceAccountKey
from rules.storage import PublicBucket, SensitiveBucketExposed
from services.identity import IdentityClassifier

logger = logging.getLogger(__name__)


class RuleEngine:
    def __init__(self, rules: list[SecurityRule], mappings: FrameworkMappingsConfig) -> None:
        self.rules = rules
        self._mappings = mappings
        missing = [r.rule_id for r in rules if r.rule_id not in mappings.rules]
        if missing:
            raise ValueError(f"rules without framework_mappings.yaml entries: {missing}")

    def evaluate(self, event: NormalizedSecurityEvent, context: ResourceContext) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rule in self.rules:
            try:
                if rule.applies(event, context):
                    matches.extend(self._annotate(m) for m in rule.evaluate(event, context))
            except Exception:
                logger.exception(
                    "rule evaluation failed",
                    extra={"rule_id": rule.rule_id, "event_id": event.event_id},
                )
        return matches

    def _annotate(self, match: RuleMatch) -> RuleMatch:
        meta = self._mappings.rules[match.rule_id]
        return match.model_copy(
            update={
                "rule_name": meta.name,
                "severity": Severity(meta.severity),
                "framework_mappings": self._mappings.mappings_for(match.rule_id),
                "recommended_action": match.recommended_action or meta.remediation_guidance,
            }
        )


def build_rule_engine(settings: Settings, config: PlatformConfig) -> RuleEngine:
    identities = IdentityClassifier(
        config.identities, settings.gcp_project_id, settings.gcp_project_number
    )
    rules: list[SecurityRule] = [
        OwnerRoleGranted(config.rules, identities),
        EditorRoleGranted(config.rules, identities),
        BroadRoleAtBroadScope(config.rules, identities),
        ExternalPrincipalPrivileged(config.rules, identities),
        ServiceAccountExcessivePermissions(config.rules, identities),
        ServiceAccountKeyTooOld(settings.service_account_key_max_age_days),
        UnexpectedServiceAccountKey(config.rules),
        PublicBucket(config.rules, identities),
        SensitiveBucketExposed(config.rules, identities),
        InternetExposedPort(config.rules),
    ]
    return RuleEngine(rules, config.mappings)
