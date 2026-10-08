"""Compute the six 0-100 risk components for one rule match, each with a reason.

Every value comes from a lookup table in risk_model.yaml, so the model can be changed
for experiments without code changes. Every component carries a plain-language reason;
these feed the "Why this score?" explanation (brief section 16).
"""

from dataclasses import dataclass

from models.context import ResourceContext
from models.events import NormalizedSecurityEvent
from risk.config import RiskModelConfig
from rules.base import RuleMatch
from rules.config import RoleConfig, StorageConfig
from services.identity import IdentityClassifier, Member, MemberKind

_PUBLIC = (MemberKind.ALL_USERS, MemberKind.ALL_AUTHENTICATED_USERS)


@dataclass(frozen=True)
class Component:
    value: float
    reason: str


def _clamp(v: float) -> float:
    return max(0.0, min(100.0, round(v, 1)))


def _member(match: RuleMatch, identities: IdentityClassifier) -> Member | None:
    raw = match.evidence.get("member") or match.principal
    return identities.classify(raw) if raw else None


def privilege(match: RuleMatch, cfg: RiskModelConfig, roles: RoleConfig) -> Component:
    p = cfg.privilege
    role = match.evidence.get("role")
    if not role:
        value = p.rule_defaults.get(match.rule_id, p.default_role_score)
        return Component(value, f"{match.rule_name or match.rule_id}: fixed privilege level")
    if role in p.roles:
        return Component(p.roles[role], f"role {role}")
    if role.endswith(tuple(roles.privileged_suffixes)):
        return Component(p.admin_suffix_score, f"admin role {role}")
    if roles.is_privileged(role):
        return Component(p.privileged_list_score, f"privileged role {role}")
    return Component(p.default_role_score, f"role {role} (not in the privilege table)")


def exposure(match: RuleMatch, member: Member | None, cfg: RiskModelConfig) -> Component:
    e = cfg.exposure
    if match.rule_id == "NET-001":
        exposed = match.evidence.get("exposed") or []
        if any(x == "all" or x.endswith(":all") for x in exposed):
            return Component(e.network_all_ports, "all ports open to the internet")
        return Component(e.network_forbidden_port, f"{', '.join(exposed)} open to the internet")
    if match.rule_id == "SA-002":
        return Component(e.new_key, "new long-lived user-managed key (can be copied and leaked)")
    if match.rule_id == "SA-001":
        age = match.evidence.get("age_days", 0)
        limit = max(1, match.evidence.get("max_age_days", 90))
        bonus = min(e.old_key_max_bonus, e.old_key_max_bonus * (age - limit) / limit)
        return Component(
            _clamp(e.old_key_base + max(0, bonus)), f"key is {age} days old (limit {limit})"
        )
    if member is None:
        return Component(e.internal, "no principal involved")

    pap = match.evidence.get("public_access_prevention")
    pap_note = f"; public access prevention {pap}" if pap else ""
    if member.kind == MemberKind.ALL_USERS:
        return Component(e.allUsers, f"anyone on the internet (allUsers){pap_note}")
    if member.kind == MemberKind.ALL_AUTHENTICATED_USERS:
        return Component(
            e.allAuthenticatedUsers, f"any Google account (allAuthenticatedUsers){pap_note}"
        )
    if member.raw.startswith(("projectOwner:", "projectEditor:", "projectViewer:")):
        return Component(e.convenience, "project role holders only")
    if member.is_external:
        return Component(e.external, f"principal outside the internal identity list ({member.raw})")
    if member.kind == MemberKind.DOMAIN:
        return Component(e.internal_domain, f"every account in internal domain {member.identity}")
    return Component(e.internal, "internal principal")


def asset(context: ResourceContext, cfg: RiskModelConfig, storage: StorageConfig) -> Component:
    a = cfg.asset
    base = a.sensitivity.get(context.sensitivity, a.sensitivity.get("unknown", 50))
    factor = a.environment_factor.get(context.environment, a.environment_factor.get("unknown", 1))
    value = base * factor
    reason = (
        f"{context.resource_kind} '{context.short_name}': "
        f"{context.sensitivity} sensitivity, {context.environment}"
    )
    if (context.data_classification or "") in storage.sensitive_data_classifications:
        value = max(value, a.sensitive_data_floor)
        reason += f", {context.data_classification} data"
    return Component(_clamp(value), reason)


def scope(match: RuleMatch, context: ResourceContext, cfg: RiskModelConfig) -> Component:
    s = cfg.scope
    if match.rule_id == "NET-001":
        if match.evidence.get("target_tags"):
            return Component(s["firewall_targeted"], "firewall applies to tagged instances only")
        return Component(
            s["firewall_all_instances"], "firewall applies to every instance in the network"
        )
    kind = context.resource_kind
    if match.resource.startswith("organizations/"):
        kind = "organization"
    elif match.resource.startswith("folders/"):
        kind = "folder"
    value = s.get(kind, s["unknown"])
    label = {
        "project": "whole project",
        "organization": "whole organization",
        "folder": "whole folder",
        "gcs_bucket": "single bucket",
        "service_account": "single service account",
    }.get(kind, kind)
    return Component(value, label)


def identity(match: RuleMatch, member: Member | None, cfg: RiskModelConfig) -> Component:
    i = cfg.identity
    if match.rule_id == "NET-001":
        return Component(i["public"], "anyone on the internet can connect")
    if member is None:
        return Component(i["unknown"], "identity unknown")
    if member.kind in _PUBLIC:
        return Component(i["public"], f"public principal {member.raw}")
    if member.raw.startswith(("projectOwner:", "projectEditor:", "projectViewer:")):
        return Component(i["convenience"], "project role holders")
    internal = "internal" if member.internal else "external"
    if member.kind == MemberKind.SERVICE_ACCOUNT:
        key = f"{internal}_service_account"
        what = "service account"
    elif member.kind in (MemberKind.GROUP, MemberKind.DOMAIN):
        key = f"{internal}_group"
        what = "group/domain"
    elif member.kind == MemberKind.USER:
        key = f"{internal}_user"
        what = "user"
    else:
        key = "unknown"
        what = "principal of unknown type"
    return Component(i.get(key, i["unknown"]), f"{internal} {what} {member.identity or member.raw}")


def contextual(
    match: RuleMatch,
    event: NormalizedSecurityEvent,
    all_matches: list[RuleMatch],
    identities: IdentityClassifier,
    cfg: RiskModelConfig,
) -> Component:
    c = cfg.contextual
    value, reasons = c.base, []
    actor = identities.classify_email(event.principal_email)
    if actor is None:
        reasons.append(
            "actor unknown (state snapshot)"
            if event.source.value == "ASSET_INVENTORY"
            else "actor unknown"
        )
    elif actor.is_external:
        value += c.external_actor
        reasons.append(f"change made by external identity {actor.identity}")
    else:
        reasons.append("change made by an internal identity")
    others = sorted(
        {
            m.rule_id
            for m in all_matches
            if m.rule_id != match.rule_id and m.principal == match.principal
        }
    )
    if others:
        value += c.compound
        reasons.append(f"compound exposure: same principal also matched {', '.join(others)}")
    return Component(_clamp(value), "; ".join(reasons))
