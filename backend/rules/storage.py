"""Cloud Storage rules STORAGE-001 and STORAGE-002.

Effective exposure (brief section 7): a public principal in a bucket policy is not proof
of public exposure. If public access prevention (PAP) is enforced on the bucket, the
binding has no effect, so it is not reported. PAP "unknown" (no live lookup possible, e.g.
synthetic events) is reported, and the evidence says it is unknown.

Two kinds of event are checked:
  * bucket IAM changes (storage.setIamPermissions): the public/external grants in the delta
  * bucket setting changes (storage.buckets.update): audit logs carry no details, so the
    bucket's *current* state from the live lookup is checked (e.g. PAP switched off on a
    bucket that already has public bindings)
"""

from models.context import ResourceContext
from rules.base import RuleMatch, SecurityRule
from rules.config import SecurityRulesConfig
from rules.helpers import binding_evidence, granted_bindings
from services.identity import IdentityClassifier

_BUCKET_UPDATE = "storage.buckets.update"


def _pap_state(context: ResourceContext) -> str:
    if context.public_access_prevention_enforced is None:
        return "unknown"
    return "enforced" if context.public_access_prevention_enforced else "not_enforced"


class _BucketRule(SecurityRule):
    def __init__(self, config: SecurityRulesConfig, identities: IdentityClassifier) -> None:
        self.config = config
        self.identities = identities

    def applies(self, event, context):
        return context.resource_kind == "gcs_bucket"

    def _base_evidence(self, context: ResourceContext) -> dict:
        return {
            "bucket": context.short_name,
            "public_access_prevention": _pap_state(context),
            "sensitivity": context.sensitivity,
            "data_classification": context.data_classification,
            "context_sources": context.sources,
        }

    def _public_state_matches(self, event, context, description_prefix: str) -> list[RuleMatch]:
        """State-based check after a bucket settings change."""
        if event.method_name != _BUCKET_UPDATE or context.public_access_prevention_enforced:
            return []
        return [
            RuleMatch(
                rule_id=self.rule_id,
                title=self.name,
                description=f"{description_prefix}: bucket {context.short_name} currently grants "
                f"access to {member} and public access prevention is not enforced.",
                principal=member,
                resource=event.resource_name,
                project=event.project_id,
                evidence={**self._base_evidence(context), "member": member,
                          "detected_via": "bucket state after settings change",
                          "changed_by": event.principal_email, "event_id": event.event_id},
                remediation_supported=True,
                match_key=f"{self.rule_id}|{event.resource_name}|{member}|state",
            )
            for member in context.current_public_members
        ]


class PublicBucket(_BucketRule):
    rule_id = "STORAGE-001"
    name = "Bucket publicly accessible"
    description = "A bucket grants access to allUsers or allAuthenticatedUsers."

    def evaluate(self, event, context):
        if context.public_access_prevention_enforced:
            return []  # PAP blocks public access, so the binding is not effective
        matches = []
        for b in granted_bindings(event):
            member = self.identities.classify(b.member)
            if member.is_public:
                matches.append(RuleMatch(
                    rule_id=self.rule_id,
                    title=self.name,
                    description=f"Bucket {context.short_name} granted {b.role} to {b.member}.",
                    principal=b.member,
                    resource=event.resource_name,
                    project=event.project_id,
                    evidence={**binding_evidence(event, b, member), **self._base_evidence(context)},
                    remediation_supported=True,
                    match_key=f"{self.rule_id}|{event.resource_name}|{b.member}|{b.role}",
                ))
        return matches + self._public_state_matches(event, context, "Public bucket")


class SensitiveBucketExposed(_BucketRule):
    rule_id = "STORAGE-002"
    name = "Sensitive bucket exposed publicly or externally"
    description = (
        "A sensitive/production-critical bucket granted access to a public or external principal."
    )

    def _is_sensitive(self, context: ResourceContext) -> bool:
        storage = self.config.storage
        return (
            context.sensitivity in storage.sensitive_levels
            or (context.data_classification or "") in storage.sensitive_data_classifications
        )

    def applies(self, event, context):
        return super().applies(event, context) and self._is_sensitive(context)

    def evaluate(self, event, context):
        matches = []
        for b in granted_bindings(event):
            member = self.identities.classify(b.member)
            if member.is_public and context.public_access_prevention_enforced:
                continue  # not effective
            if member.is_public or member.is_external:
                exposure = "public" if member.is_public else "external"
                matches.append(RuleMatch(
                    rule_id=self.rule_id,
                    title=self.name,
                    description=f"Sensitive bucket {context.short_name} "
                    f"({context.sensitivity}) granted {b.role} to {exposure} principal {b.member}.",
                    principal=b.member,
                    resource=event.resource_name,
                    project=event.project_id,
                    evidence={**binding_evidence(event, b, member), **self._base_evidence(context),
                              "exposure": exposure},
                    remediation_supported=True,
                    match_key=f"{self.rule_id}|{event.resource_name}|{b.member}|{b.role}",
                ))
        return matches + self._public_state_matches(event, context, "Sensitive bucket public")
