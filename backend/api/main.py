"""Dashboard REST API (brief section 26). OpenAPI docs at /api/docs.

Read endpoints need an authenticated user with a role (api/auth.py). Endpoints that change
state need the admin role. Data comes from Firestore (findings, assets) and BigQuery
(events, history, analytics) in the lab, or from the built-in demo dataset offline.
"""

from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from alerting.state import AlertStateStore, FirestoreAlertStateStore
from analytics.source import AnalyticsSource, BigQueryAnalytics, DemoAnalytics
from api.auth import User, current_user, require_admin
from api.views import finding_summary, identities, resources, summary
from common.app import create_service_app
from common.config import get_settings
from findings.lifecycle import InvalidTransition, check_transition
from models.enums import FindingStatus, Severity
from models.findings import StatusChange
from remediation.dispatch import REMEDIATION_ID, Dispatcher, InlineDispatcher, PubSubDispatcher
from remediation.models import AuditEntry, RemediationRecord, RemediationStatus
from remediation.policy import RemediationPolicy, evaluate, load_remediation_policy
from remediation.store import FirestoreRemediationStore, RemediationStore
from repositories.findings import FindingStore, FirestoreFindingStore
from risk.config import load_risk_model
from rules.config import load_platform_config

app = create_service_app(
    service="api",
    title="Security Monitor - API",
    description="Read API for the dashboard and approval endpoint for controlled remediation.",
    health_path="/api/health",
    path_prefix="/api",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_methods=["GET", "POST"],
    allow_credentials=False,  # identity comes from the forwarded IAP JWT, never a cookie
    allow_headers=["Authorization", "Content-Type", "X-Goog-Iap-Jwt-Assertion"],
)


# JSON responses never need to load or run anything. The Swagger UI page (/api/docs) loads
# its script and style from cdn.jsdelivr.net (FastAPI default), so it gets its own policy.
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
DOCS_CSP = (
    "default-src 'none'; script-src https://cdn.jsdelivr.net 'unsafe-inline'; "
    "style-src https://cdn.jsdelivr.net; img-src https://fastapi.tiangolo.com data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Cache-Control", "no-store")
    h.setdefault("Referrer-Policy", "no-referrer")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Strict-Transport-Security", "max-age=31536000")
    h.setdefault(
        "Content-Security-Policy", DOCS_CSP if request.url.path == "/api/docs" else API_CSP
    )
    return response


# --- data sources ------------------------------------------------------------------------------


def _use_demo() -> bool:
    s = get_settings()
    return s.api_data_source == "demo" or (s.api_data_source == "auto" and s.app_env == "local")


@lru_cache
def _demo():
    from demo.seed import build_demo_dataset

    return build_demo_dataset()


@lru_cache
def _firestore() -> FirestoreFindingStore:
    s = get_settings()
    return FirestoreFindingStore(s.gcp_project_id, s.firestore_database)


@lru_cache
def _bigquery() -> BigQueryAnalytics:
    s = get_settings()
    return BigQueryAnalytics(s.gcp_project_id, s.bigquery_dataset)


def get_store() -> FindingStore:
    return _demo().store if _use_demo() else _firestore()


def get_analytics() -> AnalyticsSource:
    if _use_demo():
        d = _demo()
        return DemoAnalytics(d.events, d.history, d.risk, alerts=d.alert_state.recent_records(1000))
    return _bigquery()


@lru_cache
def _firestore_alerts() -> FirestoreAlertStateStore:
    s = get_settings()
    return FirestoreAlertStateStore(s.gcp_project_id, s.firestore_database)


def get_alert_state() -> AlertStateStore:
    return _demo().alert_state if _use_demo() else _firestore_alerts()


@lru_cache
def _firestore_remediations() -> FirestoreRemediationStore:
    s = get_settings()
    return FirestoreRemediationStore(s.gcp_project_id, s.firestore_database)


def get_remediation_store() -> RemediationStore:
    return _demo().remediations if _use_demo() else _firestore_remediations()


@lru_cache
def _pubsub_dispatcher() -> PubSubDispatcher:
    s = get_settings()
    return PubSubDispatcher(s.gcp_project_id, s.remediation_topic)


def get_remediation_policy() -> RemediationPolicy:
    if _use_demo():
        return _demo().remediation_engine.policy  # demo-only policy (see demo/seed.py)
    return load_remediation_policy(get_settings().config_dir)


def get_dispatcher() -> Dispatcher:
    return InlineDispatcher(_demo().remediation_engine) if _use_demo() else _pubsub_dispatcher()


Store = Annotated[FindingStore, Depends(get_store)]
Remediations = Annotated[RemediationStore, Depends(get_remediation_store)]
Analytics = Annotated[AnalyticsSource, Depends(get_analytics)]
AlertState = Annotated[AlertStateStore, Depends(get_alert_state)]
AnyUser = Annotated[User, Depends(current_user)]
Admin = Annotated[User, Depends(require_admin)]
IncludeSynthetic = Annotated[bool, Query(description="include synthetic/demo data")]


def _findings(store: FindingStore, include_synthetic: bool):
    return [f for f in store.list(limit=2000) if include_synthetic or not f.synthetic]


# --- identity ----------------------------------------------------------------------------------


@app.get("/api/me", tags=["auth"])
def me(user: AnyUser) -> dict:
    s = get_settings()
    return {
        "email": user.email,
        "role": user.role,
        "data_source": "demo" if _use_demo() else "gcp",
        "remediation_enabled": s.remediation_enabled,
        "dry_run": s.dry_run,
    }


# --- findings ----------------------------------------------------------------------------------


@app.get("/api/findings", tags=["findings"])
def list_findings(
    user: AnyUser,
    store: Store,
    status: Annotated[list[FindingStatus] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    rule_id: str | None = None,
    open_only: bool = False,
    include_synthetic: IncludeSynthetic = True,
    sort: Literal["risk", "recent", "baseline"] = "risk",
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> list[dict]:
    items = _findings(store, include_synthetic)
    if status:
        items = [f for f in items if f.status in status]
    if severity:
        items = [f for f in items if f.severity in severity]
    if rule_id:
        items = [f for f in items if f.rule_id == rule_id]
    if open_only:
        from api.views import is_open

        items = [f for f in items if is_open(f)]
    key = {
        "risk": lambda f: (-f.risk_score, f.finding_id),
        "baseline": lambda f: (-(f.baseline_score or 0), f.finding_id),
        "recent": lambda f: (-f.last_seen.timestamp(), f.finding_id),
    }[sort]
    return [finding_summary(f) for f in sorted(items, key=key)[:limit]]


@app.get("/api/findings/{finding_id}", tags=["findings"])
def get_finding(
    finding_id: str, user: AnyUser, store: Store, alerts: AlertState, remediations: Remediations
) -> dict:
    finding = store.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding not found")
    return {
        **finding.model_dump(mode="json"),
        "alerts": alerts.records_for(finding_id),
        "remediations": [r.model_dump(mode="json") for r in remediations.by_finding(finding_id)],
    }


@app.get("/api/alerts", tags=["alerts"])
def list_alerts(
    user: AnyUser,
    alerts: AlertState,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    include_synthetic: IncludeSynthetic = True,
) -> list[dict]:
    """Alert records: SENT / LOGGED / QUEUED (digest) / SUPPRESSED / FAILED, newest first."""
    rows = alerts.recent_records(limit)
    return [r for r in rows if include_synthetic or not r.get("synthetic")]


class StatusUpdate(BaseModel):
    status: Literal["ACKNOWLEDGED", "SUPPRESSED", "OPEN", "REMEDIATION_PENDING"]
    note: str = Field(default="", max_length=500)


@app.post("/api/findings/{finding_id}/status", tags=["findings"])
def update_finding_status(finding_id: str, body: StatusUpdate, user: Admin, store: Store) -> dict:
    """Manual lifecycle transitions (admin only). RESOLVED/REOPENED are set by the system."""
    target = FindingStatus(body.status)
    error: list[str] = []

    def update(existing):
        error.clear()
        if existing is None:
            error.append("not_found")
            return None
        try:
            check_transition(existing.status, target)
        except InvalidTransition as exc:
            error.append(str(exc))
            return existing
        return existing.model_copy(
            update={
                "status": target,
                "status_history": [
                    *existing.status_history,
                    StatusChange(
                        status=target, at=datetime.now(UTC), by=user.email, note=body.note
                    ),
                ],
            }
        )

    _, after = store.apply(finding_id, update)
    if error and error[0] == "not_found":
        raise HTTPException(status_code=404, detail="finding not found")
    if error:
        raise HTTPException(status_code=409, detail=error[0])
    return finding_summary(after)


# --- aggregations ------------------------------------------------------------------------------


@app.get("/api/identities", tags=["views"])
def list_identities(
    user: AnyUser, store: Store, include_synthetic: IncludeSynthetic = True
) -> list[dict]:
    return identities(_findings(store, include_synthetic))


@app.get("/api/resources", tags=["views"])
def list_resources(
    user: AnyUser, store: Store, include_synthetic: IncludeSynthetic = True
) -> list[dict]:
    findings = _findings(store, include_synthetic)
    assets = store.list_assets()
    if not include_synthetic:
        real = {f.resource for f in findings}
        assets = [a for a in assets if a["resource"] in real]
    return resources(findings, assets)


@app.get("/api/risk/summary", tags=["risk"])
def risk_summary(user: AnyUser, store: Store, include_synthetic: IncludeSynthetic = True) -> dict:
    return summary(_findings(store, include_synthetic))


@app.get("/api/risk/trends", tags=["risk"])
def risk_trends(
    user: AnyUser,
    analytics: Analytics,
    days: Annotated[int, Query(ge=1, le=90)] = 14,
    include_synthetic: IncludeSynthetic = True,
) -> list[dict]:
    return analytics.risk_trend(days, include_synthetic)


# --- events, rules, remediation, analytics -----------------------------------------------------


@app.get("/api/events", tags=["events"])
def list_events(
    user: AnyUser,
    analytics: Analytics,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    include_synthetic: IncludeSynthetic = True,
) -> list[dict]:
    return analytics.recent_events(limit, include_synthetic)


def _rule(rule_id: str, meta, mappings, open_count: int) -> dict:
    return {
        "rule_id": rule_id,
        "name": meta.name,
        "static_severity": meta.severity,
        "equivalent_scc_detector": meta.scc_detector,
        "remediation_guidance": meta.remediation_guidance,
        "framework_mappings": [m.model_dump() for m in mappings.mappings_for(rule_id)],
        "open_findings": open_count,
    }


@app.get("/api/rules", tags=["rules"])
def list_rules(user: AnyUser, store: Store) -> list[dict]:
    mappings = load_platform_config(get_settings().config_dir).mappings
    from api.views import is_open

    open_counts: dict[str, int] = {}
    for f in store.list(limit=2000):
        if is_open(f):
            open_counts[f.rule_id] = open_counts.get(f.rule_id, 0) + 1
    return [
        _rule(rid, meta, mappings, open_counts.get(rid, 0)) for rid, meta in mappings.rules.items()
    ]


@app.get("/api/rules/{rule_id}", tags=["rules"])
def get_rule(rule_id: str, user: AnyUser, store: Store) -> dict:
    mappings = load_platform_config(get_settings().config_dir).mappings
    meta = mappings.rules.get(rule_id)
    if meta is None:
        raise HTTPException(status_code=404, detail="rule not found")
    from api.views import is_open

    count = sum(1 for f in store.list(limit=2000) if f.rule_id == rule_id and is_open(f))
    return _rule(rule_id, meta, mappings, count)


@app.get("/api/remediations", tags=["remediation"])
def list_remediations(
    user: AnyUser,
    remediations: Remediations,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    include_synthetic: IncludeSynthetic = True,
) -> list[dict]:
    """Remediation records, newest first: policy checks, original/intended/resulting state,
    approval and the audit trail."""
    rows = remediations.list(limit)
    return [r.model_dump(mode="json") for r in rows if include_synthetic or not r.synthetic]


def _remediation(remediations: RemediationStore, remediation_id: str) -> RemediationRecord:
    record = remediations.get(remediation_id) if REMEDIATION_ID.match(remediation_id) else None
    if record is None:
        raise HTTPException(status_code=404, detail="remediation not found")
    return record


@app.get("/api/remediations/{remediation_id}", tags=["remediation"])
def get_remediation(remediation_id: str, user: AnyUser, remediations: Remediations) -> dict:
    return _remediation(remediations, remediation_id).model_dump(mode="json")


class Decision(BaseModel):
    note: str = Field(default="", max_length=500)


def _decide(
    remediations: RemediationStore,
    remediation_id: str,
    target: RemediationStatus,
    user: User,
    note: str,
) -> RemediationRecord:
    now = datetime.now(UTC)
    error: list[str] = []

    def update(r):
        error.clear()
        if r is None or r.status != RemediationStatus.AWAITING_APPROVAL:
            error.append(
                f"remediation is {r.status.value if r else 'missing'}, not AWAITING_APPROVAL"
            )
            return r
        fields = {
            "status": target,
            "approval_note": note,
            "history": [
                *r.history,
                AuditEntry(at=now, step=target.value, by=user.email, detail=note),
            ],
        }
        if target == RemediationStatus.APPROVED:
            fields |= {"approved_by": user.email, "approved_at": now}
        return r.model_copy(update=fields)

    _, after = remediations.apply(remediation_id, update)
    if error:
        raise HTTPException(status_code=409, detail=error[0])
    return after


@app.post("/api/remediations/{remediation_id}/approve", tags=["remediation"])
def approve_remediation(
    remediation_id: str,
    user: Admin,
    remediations: Remediations,
    store: Store,
    dispatcher: Annotated[Dispatcher, Depends(get_dispatcher)],
    body: Decision | None = None,
) -> dict:
    """Authorize a dry-run-verified remediation (admin only). The policy is re-checked here and
    again by the remediation service; with execution switched off the result is BLOCKED."""
    record = _remediation(remediations, remediation_id)
    if record.status == RemediationStatus.APPROVED and record.approved_by:
        dispatcher.dispatch(remediation_id)  # idempotent retry after a failed hand-off
        return _remediation(remediations, remediation_id).model_dump(mode="json")
    finding = store.get(record.finding_id)
    if finding is None:
        raise HTTPException(status_code=409, detail="finding no longer exists")
    decision = evaluate(finding, get_remediation_policy())
    if not decision.eligible:
        raise HTTPException(status_code=409, detail="policy check failed: " + decision.reason())
    _decide(
        remediations, remediation_id, RemediationStatus.APPROVED, user, body.note if body else ""
    )
    try:
        dispatcher.dispatch(remediation_id)
    except Exception:  # noqa: BLE001
        raise HTTPException(
            status_code=502,
            detail="approved, but the request could not be "
            "sent to the remediation service; approve again to retry",
        ) from None
    return _remediation(remediations, remediation_id).model_dump(mode="json")


@app.post("/api/remediations/{remediation_id}/reject", tags=["remediation"])
def reject_remediation(
    remediation_id: str, user: Admin, remediations: Remediations, body: Decision | None = None
) -> dict:
    _remediation(remediations, remediation_id)
    after = _decide(
        remediations, remediation_id, RemediationStatus.REJECTED, user, body.note if body else ""
    )
    return after.model_dump(mode="json")


@app.get("/api/analytics/latency", tags=["analytics"])
def analytics_latency(
    user: AnyUser, analytics: Analytics, days: Annotated[int, Query(ge=1, le=90)] = 7
) -> dict:
    return analytics.latency(days)


@app.get("/api/analytics/accuracy", tags=["analytics"])
def analytics_accuracy(
    user: AnyUser,
    analytics: Analytics,
    days: Annotated[int, Query(ge=1, le=90)] = 7,
    since: Annotated[
        datetime | None,
        Query(description="only events processed at/after this time (e.g. a rule deployment)"),
    ] = None,
) -> dict:
    """Detection quality on labelled synthetic scenarios. Note: events processed before the
    evaluated rules were deployed count as misses; use `since` to exclude them."""
    return analytics.accuracy(days, since.astimezone(UTC).isoformat() if since else None)


@app.get("/api/settings", tags=["settings"])
def platform_settings(user: AnyUser) -> dict:
    """Read-only view of the configuration that drives detection and scoring."""
    s = get_settings()
    cfg = load_platform_config(s.config_dir)
    model = load_risk_model(s.config_dir)
    return {
        "risk_model": {
            "version": model.model_version,
            "weights": model.weights,
            "baseline_scores": model.baseline_scores,
        },
        "severity_thresholds": s.severity_thresholds.model_dump(),
        "service_account_key_max_age_days": s.service_account_key_max_age_days,
        "internal_identities": cfg.identities.model_dump(),
        "asset_defaults": cfg.assets.defaults,
        "network_policy": cfg.rules.network.model_dump(),
        "remediation": {
            "enabled": s.remediation_enabled,
            "dry_run": s.dry_run,
            "policy": get_remediation_policy().model_dump(),
        },
        "data_source": "demo" if _use_demo() else "gcp",
    }
