"""Aggregations over findings for the dashboard (identities, resources, summary)."""

from collections import Counter, defaultdict

from findings.lifecycle import OPEN_STATES
from models.enums import FindingStatus, Severity
from models.findings import Finding

SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _max_severity(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max((f.severity for f in findings), key=SEVERITY_ORDER.index).value


def is_open(f: Finding) -> bool:
    return f.status in OPEN_STATES


def finding_summary(f: Finding) -> dict:
    return {
        "finding_id": f.finding_id,
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity.value,
        "risk_score": f.risk_score,
        "baseline_score": f.baseline_score,
        "baseline_severity": f.baseline_severity.value if f.baseline_severity else None,
        "status": f.status.value,
        "principal": f.principal,
        "resource": f.resource,
        "project": f.project,
        "environment": f.environment,
        "sensitivity": f.sensitivity,
        "first_seen": f.first_seen,
        "last_seen": f.last_seen,
        "resolved_at": f.resolved_at,
        "occurrence_count": f.occurrence_count,
        "detection_source": f.detection_source,
        "synthetic": f.synthetic,
    }


def identities(findings: list[Finding]) -> list[dict]:
    """Infrastructure risk per identity (not a judgement about a person, brief §24)."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.principal:
            groups[f.principal].append(f)
    rows = []
    for principal, items in groups.items():
        open_items = [f for f in items if is_open(f)]
        rows.append(
            {
                "identity": principal,
                "kind": principal.split(":", 1)[0] if ":" in principal else "other",
                "risk_score": max((f.risk_score for f in open_items), default=0),
                "open_findings": len(open_items),
                "total_findings": len(items),
                "highest_severity": _max_severity(open_items),
                "privileged_roles": sorted(
                    {f.evidence.get("role") for f in open_items if f.evidence.get("role")}
                ),
                "resources": sorted({f.resource for f in items}),
                "last_seen": max(f.last_seen for f in items),
                "synthetic": all(f.synthetic for f in items),
            }
        )
    return sorted(rows, key=lambda r: (-r["risk_score"], r["identity"]))


def resources(findings: list[Finding], assets: list[dict]) -> list[dict]:
    by_resource: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_resource[f.resource].append(f)
    context = {a["resource"]: a for a in assets}
    rows = []
    for resource in set(by_resource) | set(context):
        items = by_resource.get(resource, [])
        open_items = [f for f in items if is_open(f)]
        a = context.get(resource, {})
        rows.append(
            {
                "resource": resource,
                "kind": a.get("resource_kind")
                or (items[0].evidence.get("scope") if items else None),
                "environment": a.get("environment") or (items[0].environment if items else None),
                "sensitivity": a.get("sensitivity") or (items[0].sensitivity if items else None),
                "public_access_prevention_enforced": a.get("public_access_prevention_enforced"),
                "risk_score": max((f.risk_score for f in open_items), default=0),
                "open_findings": len(open_items),
                "total_findings": len(items),
                "highest_severity": _max_severity(open_items),
                "rules": sorted({f.rule_id for f in open_items}),
                "synthetic": bool(items) and all(f.synthetic for f in items),
            }
        )
    return sorted(rows, key=lambda r: (-r["risk_score"], r["resource"]))


def summary(findings: list[Finding]) -> dict:
    open_items = [f for f in findings if is_open(f)]
    sev = Counter(f.severity.value for f in open_items)
    status = Counter(f.status.value for f in findings)
    exposure = {
        "public_buckets": len(
            {f.resource for f in open_items if f.rule_id in ("STORAGE-001", "STORAGE-002")}
        ),
        "external_principals": len({f.principal for f in open_items if f.rule_id == "IAM-004"}),
        "sensitive_resources_exposed": len(
            {f.resource for f in open_items if f.rule_id == "STORAGE-002"}
        ),
        "high_risk_iam_assignments": len(
            [
                f
                for f in open_items
                if f.rule_id.startswith("IAM-") and f.severity in (Severity.HIGH, Severity.CRITICAL)
            ]
        ),
        "internet_exposed_ports": len({f.resource for f in open_items if f.rule_id == "NET-001"}),
    }
    by_rule = Counter(f.rule_id for f in open_items)
    return {
        "total_findings": len(findings),
        "open_findings": len(open_items),
        "resolved_findings": status.get(FindingStatus.RESOLVED.value, 0)
        + status.get(FindingStatus.REMEDIATED.value, 0),
        "by_severity": {s.value: sev.get(s.value, 0) for s in reversed(SEVERITY_ORDER)},
        "by_status": dict(status),
        "by_rule": dict(by_rule),
        "exposure": exposure,
        "average_open_risk": round(sum(f.risk_score for f in open_items) / len(open_items), 1)
        if open_items
        else None,
        "average_open_baseline": round(
            sum(f.baseline_score or 0 for f in open_items) / len(open_items), 1
        )
        if open_items
        else None,
        "top_identities": identities(findings)[:5],
        "top_resources": resources(findings, [])[:5],
    }
