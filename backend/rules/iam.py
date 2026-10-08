"""IAM rules IAM-001 ... IAM-005.

Division of labour, so that one grant doesn't trip several rules for the same reason:
  IAM-001 / IAM-002  basic Owner / Editor role, to anyone
  IAM-003            service-wide admin role at project/folder/org scope, to a user/group/domain
  IAM-005            privileged/admin role at project/folder/org scope, to a service account
                     (Owner/Editor are left to IAM-001/002)
  IAM-004            any privileged role to an EXTERNAL principal. Deliberately overlaps
                     with the rules above: "who" and "what" are separate risks (compound
                     exposure, Experiment 6)
"""

from typing import ClassVar

from models.context import ResourceContext
from models.events import NormalizedSecurityEvent
from rules.base import RuleMatch, SecurityRule
from rules.config import SecurityRulesConfig
from rules.helpers import binding_evidence, granted_bindings, is_org_level_scope
from services.identity import IdentityClassifier, MemberKind


class _BindingRule(SecurityRule):
    remediation_supported: ClassVar[bool] = True

    def __init__(self, config: SecurityRulesConfig, identities: IdentityClassifier) -> None:
        self.config = config
        self.identities = identities

    def applies(self, event: NormalizedSecurityEvent, context: ResourceContext) -> bool:
        return bool(granted_bindings(event))

    def _match(self, event, context, binding, member, description: str) -> RuleMatch:
        return RuleMatch(
            rule_id=self.rule_id,
            title=self.name,
            description=description,
            principal=binding.member,
            resource=event.resource_name,
            project=event.project_id,
            evidence={**binding_evidence(event, binding, member), "scope": context.resource_kind},
            remediation_supported=self.remediation_supported,
            match_key=f"{self.rule_id}|{event.resource_name}|{binding.member}|{binding.role}",
        )


class OwnerRoleGranted(_BindingRule):
    rule_id = "IAM-001"
    name = "Owner role granted"
    description = "A principal was granted the basic Owner role."

    def evaluate(self, event, context):
        return [
            self._match(event, context, b, self.identities.classify(b.member),
                        f"{b.member} was granted roles/owner on {event.resource_name}.")
            for b in granted_bindings(event)
            if b.role == self.config.roles.owner
        ]


class EditorRoleGranted(_BindingRule):
    rule_id = "IAM-002"
    name = "Editor role granted"
    description = "A principal was granted the basic Editor role."

    def evaluate(self, event, context):
        return [
            self._match(event, context, b, self.identities.classify(b.member),
                        f"{b.member} was granted roles/editor on {event.resource_name}.")
            for b in granted_bindings(event)
            if b.role == self.config.roles.editor
        ]


class BroadRoleAtBroadScope(_BindingRule):
    rule_id = "IAM-003"
    name = "Broad role granted at project scope"
    description = "A service-wide admin role was granted on a whole project/folder/organization."

    _HUMAN_KINDS = {MemberKind.USER, MemberKind.GROUP, MemberKind.DOMAIN}

    def evaluate(self, event, context):
        if not is_org_level_scope(event, context):
            return []
        matches = []
        for b in granted_bindings(event):
            member = self.identities.classify(b.member)
            if b.role in self.config.roles.broad_scope and member.kind in self._HUMAN_KINDS:
                matches.append(self._match(
                    event, context, b, member,
                    f"{b.member} was granted {b.role} on the whole {context.resource_kind} "
                    f"{event.resource_name}; grant it on specific resources instead."))
        return matches


class ExternalPrincipalPrivileged(_BindingRule):
    rule_id = "IAM-004"
    name = "External principal received privileged access"
    description = "A principal outside the internal identity list received a privileged role."

    def evaluate(self, event, context):
        matches = []
        for b in granted_bindings(event):
            member = self.identities.classify(b.member)
            if member.is_external and self.config.roles.is_privileged(b.role):
                matches.append(self._match(
                    event, context, b, member,
                    f"External principal {b.member} was granted privileged role {b.role} "
                    f"on {event.resource_name}."))
        return matches


class ServiceAccountExcessivePermissions(_BindingRule):
    rule_id = "IAM-005"
    name = "Service account received excessive permissions"
    description = "A service account received an admin/privileged role at project scope."

    def evaluate(self, event, context):
        if not is_org_level_scope(event, context):
            return []
        roles = self.config.roles
        basic = {roles.owner, roles.editor}
        matches = []
        for b in granted_bindings(event):
            member = self.identities.classify(b.member)
            if member.kind != MemberKind.SERVICE_ACCOUNT or b.role in basic:
                continue
            if b.role in roles.broad_scope or roles.is_privileged(b.role):
                matches.append(self._match(
                    event, context, b, member,
                    f"Service account {member.identity} was granted {b.role} on the whole "
                    f"{context.resource_kind} {event.resource_name}."))
        return matches
