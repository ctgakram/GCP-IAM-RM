"""Network exposure rule NET-001.

Checks VPC firewall rule changes for ingress from the internet to ports this project's
policy forbids exposing (network.forbidden_ports), or to all ports. Deliberately not a
network scanner (brief section 7): it only judges firewall rule definitions.
"""

from models.enums import EventSource
from models.events import NormalizedSecurityEvent
from rules.base import RuleMatch, SecurityRule
from rules.config import SecurityRulesConfig
from rules.helpers import pick

_FIREWALL_WRITE_METHODS = ("compute.firewalls.insert", "compute.firewalls.patch",
                           "compute.firewalls.update")


def _port_ranges(ports: list[str] | None) -> list[tuple[int, int]] | None:
    """None means every port."""
    if not ports:
        return None
    ranges = []
    for p in ports:
        lo, _, hi = str(p).partition("-")
        try:
            ranges.append((int(lo), int(hi or lo)))
        except ValueError:
            continue
    return ranges


def exposed_ports(firewall: dict, forbidden: list[int]) -> list[str]:
    """Forbidden ports (or 'all') that the firewall's allow entries open."""
    found: list[str] = []
    for entry in pick(firewall, "allowed", default=[]) or []:
        protocol = str(pick(entry, "IPProtocol", "ip_protocol", "ipProtocol", default="")).lower()
        if protocol == "all":
            return ["all"]
        if protocol not in ("tcp", "udp", "sctp"):
            continue
        ranges = _port_ranges(pick(entry, "ports", default=None))
        if ranges is None:
            return [f"{protocol}:all"]
        for port in forbidden:
            if any(lo <= port <= hi for lo, hi in ranges):
                found.append(f"{protocol}:{port}")
    return sorted(set(found))


class InternetExposedPort(SecurityRule):
    rule_id = "NET-001"
    name = "Internet-exposed service port"
    description = "A firewall rule allows ingress from the internet to a forbidden port."

    def __init__(self, config: SecurityRulesConfig) -> None:
        self.network = config.network

    def applies(self, event: NormalizedSecurityEvent, context):
        written = event.method_name.endswith(_FIREWALL_WRITE_METHODS)
        snapshot = event.source == EventSource.ASSET_INVENTORY
        return (
            event.service_name == "compute.googleapis.com"
            and (written or snapshot)
            and bool((event.after_state or {}).get("firewall"))
        )

    def evaluate(self, event, context):
        fw = event.after_state["firewall"]
        if str(pick(fw, "direction", default="INGRESS")).upper() != "INGRESS":
            return []
        if pick(fw, "disabled", default=False) is True:
            return []
        sources = pick(fw, "sourceRanges", "source_ranges", default=[]) or []
        internet = sorted(set(sources) & set(self.network.internet_ranges))
        if not internet:
            return []
        ports = exposed_ports(fw, self.network.forbidden_ports)
        if not ports:
            return []
        name = pick(fw, "name", default=context.short_name)
        return [
            RuleMatch(
                rule_id=self.rule_id,
                title=self.name,
                description=f"Firewall rule {name} allows {', '.join(ports)} from "
                f"{', '.join(internet)}.",
                principal=None,
                resource=event.resource_name,
                project=event.project_id,
                evidence={
                    "firewall": name,
                    "network": pick(fw, "network", default=None),
                    "source_ranges": sources,
                    "exposed": ports,
                    "target_tags": pick(fw, "targetTags", "target_tags", default=None),
                    "changed_by": event.principal_email,
                    "event_id": event.event_id,
                    "event_time": event.event_time.isoformat(),
                },
                remediation_supported=True,
                match_key=f"{self.rule_id}|{event.resource_name}",
            )
        ]
