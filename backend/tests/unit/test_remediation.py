"""Controlled remediation: policy, proposal, dry run, authorization, execution, verification."""

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from analyzer.dedup import InMemoryProcessedEventStore
from analyzer.processor import EventProcessor
from analyzer.sinks import FindingSink
from common.config import Settings
from findings.manager import FindingManager
from models.enums import EventSource, FindingStatus
from remediation.actions import BucketState, InMemoryBucketIam
from remediation.dispatch import RecordingDispatcher
from remediation.engine import InProgress, RemediationEngine
from remediation.models import RemediationStatus as R
from remediation.policy import RemediationPolicy, evaluate, load_remediation_policy
from remediation.proposer import RemediationProposer
from remediation.store import InMemoryRemediationStore
from repositories.findings import InMemoryFindingStore
from risk.config import load_risk_model
from risk.engine import RiskEngine
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher
from services.identity import IdentityClassifier
from synthetic.scenarios import ScenarioContext, generate

PROJECT = "lab-project"
T0 = datetime(2026, 10, 20, 9, 0, tzinfo=UTC)
BUCKET = "secmon-remtest-lab-1"
ADMIN = "akramul.net@gmail.com"
LABEL = {"secmon-remediation": "allowed"}


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now


def public_event(
    bucket=BUCKET,
    event_id="e-public",
    role="roles/storage.objectViewer",
    action="ADD",
    source=EventSource.AUDIT_LOG,
):
    e = generate("public_bucket", ScenarioContext(project_id=PROJECT, now=T0))
    return e.model_copy(
        update={
            "event_id": event_id,
            "source": source,
            "resource_name": f"projects/_/buckets/{bucket}",
            "after_state": {
                "delta_source": "policyDelta",
                "binding_deltas": [{"action": action, "role": role, "member": "allUsers"}],
            },
        }
    )


@pytest.fixture
def env():
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number="1")
    config = load_platform_config(settings.config_dir)
    policy = load_remediation_policy(settings.config_dir)
    findings, records, clock = InMemoryFindingStore(), InMemoryRemediationStore(), Clock()
    buckets = InMemoryBucketIam(
        {
            BUCKET: BucketState(
                dict(LABEL),
                [
                    {
                        "role": "roles/storage.objectViewer",
                        "members": ["allUsers", "user:team@example.test"],
                    },
                    {"role": "roles/storage.admin", "members": ["user:owner@example.test"]},
                ],
                "1",
            )
        }
    )
    dispatcher = RecordingDispatcher()
    proposer = RemediationProposer(records, policy, dispatcher, clock=clock)
    processor = EventProcessor(
        InMemoryProcessedEventStore(),
        [FindingSink(FindingManager(findings), findings, listeners=[proposer])],
        enricher=ContextEnricher(AssetClassifier(config.assets)),
        rules=build_rule_engine(settings, config),
        scorer=RiskEngine(
            load_risk_model(settings.config_dir),
            config.rules,
            IdentityClassifier(config.identities, PROJECT, "1"),
            settings.severity_thresholds,
        ),
    )
    history: list[dict] = []

    class History:
        def write(self, rows):
            history.extend(rows)

    def engine(can_execute=False):
        return RemediationEngine(
            records,
            findings,
            policy,
            buckets,
            can_execute,
            {ADMIN},
            history_writer=History(),
            clock=clock,
        )

    return {
        "processor": processor,
        "findings": findings,
        "records": records,
        "policy": policy,
        "buckets": buckets,
        "dispatcher": dispatcher,
        "engine": engine,
        "clock": clock,
        "history": history,
    }


def proposed(env):
    env["processor"].process(public_event())
    [rid] = env["dispatcher"].sent
    return rid


def approve(env, rid, by=ADMIN):
    def update(r):
        return r.model_copy(
            update={"status": R.APPROVED, "approved_by": by, "approved_at": env["clock"].now}
        )

    env["records"].apply(rid, update)


# --- policy ------------------------------------------------------------------------------------


def test_policy_file_defaults_are_strict():
    p = load_remediation_policy(Settings().config_dir)
    assert p.require_approval is True and p.allow_synthetic is False
    assert set(p.actions) == {"STORAGE-001"}
    assert p.actions["STORAGE-001"].allowed_resource_patterns == ["secmon-remtest-*"]


def test_policy_cannot_disable_approval():
    with pytest.raises(ValueError, match="require_approval"):
        RemediationPolicy(
            require_approval=False, require_score_at_least=50, allowed_environments=["lab"]
        )


def test_eligible_finding_and_each_failing_check(env):
    env["processor"].process(public_event())
    [f] = env["findings"].findings.values()
    assert evaluate(f, env["policy"]).eligible
    cases = {
        "resource_allowlisted": f.model_copy(update={"resource": "projects/_/buckets/prod-data"}),
        "risk_threshold": f.model_copy(update={"risk_score": 49.9}),
        "not_synthetic": f.model_copy(update={"synthetic": True}),
        "finding_open": f.model_copy(update={"status": FindingStatus.RESOLVED}),
        "target_parameters": f.model_copy(
            update={"evidence": {**f.evidence, "member": "user:x@y"}}
        ),
        "rule_allowlisted": f.model_copy(update={"rule_id": "IAM-001"}),
        "environment": f.model_copy(update={"environment": "staging"}),
    }
    for check, finding in cases.items():
        d = evaluate(finding, env["policy"])
        assert not d.eligible and check in {c.check for c in d.failed}, check


# --- proposal ----------------------------------------------------------------------------------


def test_proposal_created_once_and_dispatched(env):
    rid = proposed(env)
    r = env["records"].get(rid)
    assert r.status == R.PROPOSED and r.action == "storage.remove_public_member"
    assert r.target["bucket"] == BUCKET and r.target["member"] == "allUsers"
    assert r.event_time == T0 and r.initiated_by == "policy-engine"
    env["processor"].process(public_event())  # redelivery: deduplicated, no second record
    assert len(env["records"].records) == 1


def test_no_proposal_for_non_allowlisted_or_synthetic(env):
    env["processor"].process(public_event(bucket="customer-data-prod-1", event_id="e1"))
    env["processor"].process(
        public_event(event_id="e2", source=EventSource.SYNTHETIC, bucket="secmon-remtest-other")
    )
    assert env["records"].records == {} and env["dispatcher"].sent == []


# --- dry run -----------------------------------------------------------------------------------


def test_dry_run_records_state_and_changes_nothing(env):
    rid = proposed(env)
    assert env["engine"]().handle(rid) == "AWAITING_APPROVAL"
    r = env["records"].get(rid)
    assert r.original_state["roles_with_member"] == ["roles/storage.objectViewer"]
    assert r.intended_state["remove_member"] == "allUsers" and r.dry_run_at == T0
    assert "add-iam-policy-binding" in r.rollback["commands"][0]
    assert env["buckets"].writes == [] and r.mode == "DRY_RUN"
    assert env["history"][-1]["status"] == "AWAITING_APPROVAL"


def test_dry_run_requires_label_on_live_bucket(env):
    env["buckets"].buckets[BUCKET].labels.clear()
    rid = proposed(env)
    assert env["engine"]().handle(rid) == "FAILED"
    assert "required label" in env["records"].get(rid).error


def test_dry_run_not_needed_when_already_secure(env):
    rid = proposed(env)
    env["buckets"].buckets[BUCKET].bindings[0]["members"] = ["user:team@example.test"]
    assert env["engine"]().handle(rid) == "NOT_NEEDED"


# --- authorization and execution -------------------------------------------------------------


def test_approved_but_execution_disabled_is_blocked(env):
    rid = proposed(env)
    env["engine"]().handle(rid)
    approve(env, rid)
    assert env["engine"](can_execute=False).handle(rid) == "BLOCKED"
    assert "switched off" in env["records"].get(rid).error
    assert env["buckets"].writes == []


def test_executes_verifies_and_marks_finding_remediated(env):
    rid = proposed(env)
    env["engine"]().handle(rid)
    approve(env, rid)
    env["clock"].now = T0 + timedelta(seconds=30)
    assert env["engine"](can_execute=True).handle(rid) == "VERIFIED"
    r = env["records"].get(rid)
    assert (
        r.mode == "EXECUTE" and r.success is True and r.resulting_state["roles_with_member"] == []
    )
    bindings = env["buckets"].buckets[BUCKET].bindings
    assert {"role": "roles/storage.objectViewer", "members": ["user:team@example.test"]} in bindings
    assert {"role": "roles/storage.admin", "members": ["user:owner@example.test"]} in bindings
    f = env["findings"].get(r.finding_id)
    assert f.status == FindingStatus.REMEDIATED and f.remediated_at == r.verified_at
    assert [h.status for h in f.status_history][-2:] == [
        FindingStatus.REMEDIATION_PENDING,
        FindingStatus.REMEDIATED,
    ]
    assert [row["status"] for row in env["history"]] == ["AWAITING_APPROVAL", "VERIFIED"]

    # The audit-log event of the change independently closes the finding.
    env["processor"].process(public_event(event_id="e-removal", action="REMOVE"))
    assert env["findings"].get(r.finding_id).status == FindingStatus.RESOLVED


def test_non_admin_approver_is_blocked(env):
    rid = proposed(env)
    env["engine"]().handle(rid)
    approve(env, rid, by="intruder@example.test")
    assert env["engine"](can_execute=True).handle(rid) == "BLOCKED"
    assert env["buckets"].writes == []


def test_policy_rechecked_at_execution(env):
    rid = proposed(env)
    env["engine"]().handle(rid)
    approve(env, rid)
    fid = env["records"].get(rid).finding_id
    env["findings"].apply(fid, lambda f: f.model_copy(update={"status": FindingStatus.SUPPRESSED}))
    assert env["engine"](can_execute=True).handle(rid) == "BLOCKED"
    assert env["buckets"].writes == []


def test_concurrent_change_fails_safely(env):
    rid = proposed(env)
    env["engine"]().handle(rid)
    approve(env, rid)
    iam = env["buckets"]
    real_read = iam.read

    def racing_read(bucket):
        state = real_read(bucket)
        iam.buckets[bucket].etag = "99"  # someone else wrote after our read
        return state

    iam.read = racing_read
    assert env["engine"](can_execute=True).handle(rid) == "FAILED"
    assert "etag" in env["records"].get(rid).error


def test_claims_make_redelivery_safe(env):
    rid = proposed(env)
    engine = env["engine"]()
    engine.handle(rid)
    assert engine.handle(rid) == "AWAITING_APPROVAL"  # no-op: nothing to do in this state
    approve(env, rid)
    env["records"].apply(
        rid, lambda r: r.model_copy(update={"status": R.EXECUTING, "claimed_at": env["clock"].now})
    )
    with pytest.raises(InProgress):
        env["engine"](can_execute=True).handle(rid)
    env["clock"].now = T0 + timedelta(minutes=6)  # lease expired: take over
    assert env["engine"](can_execute=True).handle(rid) == "VERIFIED"


# --- remediation service endpoint --------------------------------------------------------------


def _push(data: dict) -> dict:
    return {
        "message": {"data": base64.b64encode(json.dumps(data).encode()).decode(), "messageId": "1"},
        "subscription": "s",
    }


def test_service_rejects_malformed_requests(env):
    from remediation.main import app, get_engine

    app.dependency_overrides[get_engine] = lambda: env["engine"]()
    try:
        client = TestClient(app)
        assert client.post("/", json={"nope": 1}).status_code == 400
        assert client.post("/", json=_push({"remediation_id": "../etc"})).status_code == 400
        assert client.post("/", json=_push({"action": "delete everything"})).status_code == 400
        rid = proposed(env)
        res = client.post("/", json=_push({"remediation_id": rid}))
        assert res.status_code == 200 and res.json()["status"] == "AWAITING_APPROVAL"
    finally:
        app.dependency_overrides.clear()


# --- API ---------------------------------------------------------------------------------------


def test_api_remediation_flow_on_demo_data(monkeypatch):
    from api.main import app
    from common.config import get_settings

    monkeypatch.setenv("AUTH_MODE", "local")
    get_settings.cache_clear()
    client = TestClient(app)
    records = client.get("/api/remediations").json()
    waiting = [r for r in records if r["status"] == "AWAITING_APPROVAL"]
    assert waiting and all(r["synthetic"] for r in waiting)
    rid = waiting[0]["remediation_id"]
    assert client.get(f"/api/findings/{waiting[0]['finding_id']}").json()["remediations"]

    assert client.post("/api/remediations/rem-bad/approve").status_code == 404
    res = client.post(f"/api/remediations/{rid}/approve", json={"note": "viva demo"})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["approved_by"] == "akramul.net@gmail.com"
    assert body["status"] == "BLOCKED"  # default settings: dry-run, nothing changed
    assert client.post(f"/api/remediations/{rid}/approve").status_code == 409
    assert client.post(f"/api/remediations/{rid}/reject").status_code == 409

    other = waiting[1]["remediation_id"]
    assert client.post(f"/api/remediations/{other}/reject").json()["status"] == "REJECTED"
