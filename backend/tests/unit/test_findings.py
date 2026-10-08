"""Finding lifecycle and Finding Manager, with the real rules, risk model and config."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from analyzer.dedup import InMemoryProcessedEventStore
from analyzer.main import app, get_processor, get_scanner
from analyzer.processor import EventProcessor
from analyzer.sinks import FindingSink, history_rows
from common.config import Settings
from findings.lifecycle import InvalidTransition, check_transition, status_after_observation
from findings.manager import FindingManager
from inventory.scanner import FIREWALL_ASSET, iam_policy_events, resource_events
from models.enums import ChangeType
from models.enums import FindingStatus as S
from repositories.findings import InMemoryFindingStore
from risk.config import load_risk_model
from risk.engine import RiskEngine
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher
from services.identity import IdentityClassifier
from synthetic.scenarios import ScenarioContext, generate

PROJECT, NUMBER = "lab-project", "123"


class HistoryCollector:
    def __init__(self):
        self.rows = []

    def write(self, rows):
        self.rows.extend(rows)


@pytest.fixture
def pipeline():
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number=NUMBER)
    config = load_platform_config(settings.config_dir)
    identities = IdentityClassifier(config.identities, PROJECT, NUMBER)
    store, history = InMemoryFindingStore(), HistoryCollector()
    sink = FindingSink(FindingManager(store), store, history)
    processor = EventProcessor(
        InMemoryProcessedEventStore(),
        [sink],
        enricher=ContextEnricher(AssetClassifier(config.assets)),
        rules=build_rule_engine(settings, config),
        scorer=RiskEngine(
            load_risk_model(settings.config_dir),
            config.rules,
            identities,
            settings.severity_thresholds,
        ),
    )
    return processor, store, history, sink


def at(minutes):
    return datetime(2026, 10, 8, 12, 0, tzinfo=UTC) + timedelta(minutes=minutes)


def public_bucket(minutes, action="ADD", event_id=None):
    e = generate(
        "public_bucket", ScenarioContext(project_id=PROJECT, now=at(minutes)), event_id=event_id
    )
    delta = {**e.after_state["binding_deltas"][0], "action": action}
    return e.model_copy(
        update={"after_state": {"delta_source": "policyDelta", "binding_deltas": [delta]}}
    )


# --- lifecycle rules -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("current", "expected"),
    [
        (S.OPEN, S.OPEN),
        (S.ACKNOWLEDGED, S.ACKNOWLEDGED),
        (S.SUPPRESSED, S.SUPPRESSED),
        (S.RESOLVED, S.REOPENED),
        (S.REMEDIATED, S.REOPENED),
        (S.REOPENED, S.REOPENED),
    ],
)
def test_status_after_new_observation(current, expected):
    assert status_after_observation(current) == expected


def test_transition_rules():
    check_transition(S.OPEN, S.ACKNOWLEDGED)
    check_transition(S.REMEDIATION_PENDING, S.REMEDIATED)
    check_transition(S.RESOLVED, S.REOPENED)
    with pytest.raises(InvalidTransition):
        check_transition(S.RESOLVED, S.ACKNOWLEDGED)
    with pytest.raises(InvalidTransition):
        check_transition(S.OPEN, S.REOPENED)


# --- create, refresh, idempotency ------------------------------------------------------------


def test_detection_creates_open_finding_with_explanation(pipeline):
    processor, store, history, _ = pipeline
    processor.process(public_bucket(0))
    [f] = store.findings.values()
    assert (f.rule_id, f.status, f.occurrence_count) == ("STORAGE-001", S.OPEN, 1)
    assert f.first_seen == f.last_seen == at(0)
    assert f.risk is not None and f.risk.primary_contributors
    assert f.baseline_score == 65 and f.environment == "production" and f.synthetic
    assert [h.status for h in f.status_history] == [S.OPEN]
    assert [r["status"] for r in history.rows] == ["OPEN"]
    assert store.assets  # asset context recorded


def test_repeat_observation_refreshes_without_new_history(pipeline):
    processor, store, history, _ = pipeline
    processor.process(public_bucket(0))
    processor.process(public_bucket(5))
    [f] = store.findings.values()
    assert f.occurrence_count == 2 and f.last_seen == at(5) and f.first_seen == at(0)
    assert len(history.rows) == 1  # same score, same status: nothing to append


def test_same_event_applied_twice_counts_once(pipeline):
    """A redelivery (e.g. after BigQuery failed and the dedup claim was released) replays
    the same event and scores into the Finding Manager; it must not double-count."""
    processor, store, _, _ = pipeline
    event = public_bucket(0, event_id="evt-1")
    outcome = processor.process(event)
    again = FindingManager(store).record(event, outcome.result.scored, outcome.result.context)
    assert again == []
    [f] = store.findings.values()
    assert f.occurrence_count == 1 and f.recent_event_ids == ["evt-1"]


# --- resolution and reopening ------------------------------------------------------------------


def test_removed_binding_resolves_and_return_reopens(pipeline):
    processor, store, history, _ = pipeline
    processor.process(public_bucket(0))
    processor.process(public_bucket(3, action="REMOVE"))
    [f] = store.findings.values()
    assert f.status == S.RESOLVED and f.resolved_at == at(3)
    assert f.status_history[-1].note.startswith("binding roles/storage.objectViewer for allUsers")

    processor.process(public_bucket(10))
    [f] = store.findings.values()
    assert f.status == S.REOPENED and f.resolved_at is None and f.occurrence_count == 2
    assert [h.status for h in f.status_history] == [S.OPEN, S.RESOLVED, S.REOPENED]
    assert [r["status"] for r in history.rows] == ["OPEN", "RESOLVED", "REOPENED"]


def test_resolution_ignores_unrelated_removals(pipeline):
    processor, store, _, _ = pipeline
    processor.process(public_bucket(0))
    other = public_bucket(2, action="REMOVE")
    delta = {**other.after_state["binding_deltas"][0], "member": "user:someone@example.test"}
    processor.process(
        other.model_copy(
            update={"after_state": {"delta_source": "policyDelta", "binding_deltas": [delta]}}
        )
    )
    assert next(iter(store.findings.values())).status == S.OPEN


def test_acknowledged_finding_keeps_status_on_reobservation(pipeline):
    processor, store, _, _ = pipeline
    processor.process(public_bucket(0))
    fid = next(iter(store.findings))
    store.findings[fid] = store.findings[fid].model_copy(update={"status": S.ACKNOWLEDGED})
    processor.process(public_bucket(5))
    assert store.findings[fid].status == S.ACKNOWLEDGED


def test_snapshot_without_binding_resolves_finding(pipeline):
    processor, store, _, _ = pipeline
    owner = generate("owner_grant", ScenarioContext(project_id=PROJECT, now=at(0)))
    processor.process(owner)
    assert {f.status for f in store.findings.values()} == {S.OPEN}
    [snapshot] = iam_policy_events(
        [
            {
                "resource": f"//cloudresourcemanager.googleapis.com/projects/{NUMBER}",
                "policy": {
                    "bindings": [{"role": "roles/viewer", "members": ["user:x@example.test"]}]
                },
            }
        ],
        PROJECT,
        NUMBER,
        at(30),
        epoch="t",
    )
    processor.process(snapshot)
    statuses = {f.rule_id: f.status for f in store.findings.values()}
    assert statuses == {"IAM-001": S.RESOLVED, "IAM-004": S.RESOLVED}


def test_firewall_fixed_or_deleted_resolves_net001(pipeline):
    processor, store, _, _ = pipeline
    fw = generate("public_ssh_firewall", ScenarioContext(project_id=PROJECT, now=at(0)))
    processor.process(fw)
    fixed = fw.model_copy(
        update={
            "event_id": "fw-fixed",
            "event_time": at(4),
            "method_name": "v1.compute.firewalls.patch",
            "change_type": ChangeType.UPDATE,
            "after_state": {
                "firewall": {**fw.after_state["firewall"], "sourceRanges": ["10.0.0.0/8"]}
            },
        }
    )
    processor.process(fixed)
    [f] = store.findings.values()
    assert f.status == S.RESOLVED and f.resolved_at == at(4)

    processor.process(fw.model_copy(update={"event_id": "fw-again", "event_time": at(6)}))
    deleted = fw.model_copy(
        update={
            "event_id": "fw-del",
            "event_time": at(8),
            "after_state": None,
            "method_name": "v1.compute.firewalls.delete",
            "change_type": ChangeType.DELETE,
        }
    )
    processor.process(deleted)
    [f] = store.findings.values()
    assert f.status == S.RESOLVED and f.status_history[-1].note == "firewall rule deleted"


def test_history_rows_shape(pipeline):
    processor, _, _, sink = pipeline
    processor.process(public_bucket(0))
    [row] = history_rows(sink.last_changes, at(1))
    assert row["status"] == "OPEN" and row["synthetic"] is True and row["first_seen"]


# --- scheduled scan endpoint -------------------------------------------------------------------


def test_scan_endpoint_processes_snapshots_and_dedups(pipeline):
    processor, store, _, _ = pipeline
    firewall = {
        "name": "default-allow-ssh",
        "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
    }

    def scanner():
        return resource_events(
            [
                {
                    "name": f"//compute.googleapis.com/projects/{PROJECT}/global/firewalls/"
                    "default-allow-ssh",
                    "asset_type": FIREWALL_ASSET,
                    "data": firewall,
                }
            ],
            PROJECT,
            NUMBER,
            at(0),
            epoch="2",
        )

    app.dependency_overrides[get_processor] = lambda: processor
    app.dependency_overrides[get_scanner] = lambda: scanner
    try:
        client = TestClient(app)
        first = client.post("/scan").json()
        second = client.post("/scan").json()
    finally:
        app.dependency_overrides.clear()
    assert first == {
        "snapshot_events": 1,
        "processed": 1,
        "duplicates": 0,
        "in_progress": 0,
        "matched_rules": {"NET-001": 1},
    }
    assert second["duplicates"] == 1 and second["processed"] == 0
    [f] = store.findings.values()
    assert f.detection_source == "ASSET_INVENTORY" and f.occurrence_count == 1


def test_scan_failure_returns_502(pipeline):
    def broken():
        raise PermissionError("cloudasset denied")

    app.dependency_overrides[get_processor] = lambda: pipeline[0]
    app.dependency_overrides[get_scanner] = lambda: broken
    try:
        response = TestClient(app).post("/scan")
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 502 and "cloudasset" not in response.text
