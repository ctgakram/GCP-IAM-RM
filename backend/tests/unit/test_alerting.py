"""Alert Manager policy, storm prevention, idempotency, providers, digest, API."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from alerting.manager import AlertManager, AlertPolicy, load_policy
from alerting.providers import (
    AlertItem,
    AlertMessage,
    DeliveryError,
    EmailProvider,
    LogProvider,
    SlackProvider,
    build_providers,
)
from alerting.state import InMemoryAlertStateStore
from analyzer.dedup import InMemoryProcessedEventStore
from analyzer.processor import EventProcessor
from analyzer.sinks import FindingSink
from common.config import Settings
from findings.manager import FindingManager
from repositories.findings import InMemoryFindingStore
from risk.config import load_risk_model
from risk.engine import RiskEngine
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher
from services.identity import IdentityClassifier
from synthetic.experiments import experiment_6_ladder
from synthetic.scenarios import ScenarioContext, generate

PROJECT = "lab-project"
T0 = datetime(2026, 10, 19, 9, 0, tzinfo=UTC)


class FakeProvider:
    def __init__(self, channel="slack", fail=False):
        self.channel = channel
        self.fail = fail
        self.sent: list[AlertMessage] = []

    def send(self, message):
        if self.fail:
            raise DeliveryError("boom")
        self.sent.append(message)


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now


@pytest.fixture
def env():
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number="1")
    config = load_platform_config(settings.config_dir)
    store, state, clock = InMemoryFindingStore(), InMemoryAlertStateStore(), Clock()
    provider = FakeProvider()
    history: list[dict] = []

    class History:
        def write(self, rows):
            history.extend(rows)

    policy = replace(load_policy(settings.config_dir), include_synthetic=True)
    alerts = AlertManager(
        [provider],
        state,
        policy,
        "https://dash.example.test/",
        history_writer=History(),
        clock=clock,
    )
    processor = EventProcessor(
        InMemoryProcessedEventStore(),
        [FindingSink(FindingManager(store), store, listeners=[alerts])],
        enricher=ContextEnricher(AssetClassifier(config.assets)),
        rules=build_rule_engine(settings, config),
        scorer=RiskEngine(
            load_risk_model(settings.config_dir),
            config.rules,
            IdentityClassifier(config.identities, PROJECT, "1"),
            settings.severity_thresholds,
        ),
    )
    return {
        "processor": processor,
        "alerts": alerts,
        "state": state,
        "provider": provider,
        "history": history,
        "clock": clock,
        "store": store,
    }


def event(name="owner_grant", **kw):
    return generate(name, ScenarioContext(project_id=PROJECT, now=T0), **kw)


# --- policy -----------------------------------------------------------------------------------


def test_default_policy_file():
    p = load_policy(Settings().config_dir)
    assert p.immediate_severities == ("CRITICAL", "HIGH") and p.digest_severities == ("MEDIUM",)
    assert p.cooldown == timedelta(hours=6) and p.include_synthetic is False


def test_critical_event_sends_one_grouped_message(env):
    env["processor"].process(event("owner_grant"))  # IAM-001 + IAM-004, both CRITICAL
    [msg] = env["provider"].sent
    assert {i.rule_id for i in msg.items} == {"IAM-001", "IAM-004"}
    assert msg.subject.startswith("[SecMon CRITICAL]") and "(+1 more)" in msg.subject
    assert all(i.url.startswith("https://dash.example.test/findings/f-") for i in msg.items)
    assert all(i.contributors for i in msg.items)
    sent = [r for r in env["history"] if r["status"] == "SENT"]
    assert len(sent) == 2 and all(r["sent_at"] and r["event_time"] for r in sent)


def test_medium_goes_to_digest_and_low_nowhere(env):
    # Editor to an internal SA on a dev project, by an internal actor -> 49.5 MEDIUM
    dev = experiment_6_ladder(PROJECT)[0]
    env["processor"].process(dev.event)
    assert env["provider"].sent == []
    assert len(env["state"].digest) == 1
    result = env["alerts"].send_digest()
    assert result["items"] == 1 and result["channels"] == {"slack": "SENT"}
    assert env["provider"].sent[0].digest and env["state"].digest == {}
    assert env["alerts"].send_digest() == {"items": 0, "channels": {}}


def test_synthetic_findings_do_not_alert_by_default(env):
    env["alerts"].policy = replace(env["alerts"].policy, include_synthetic=False)
    env["processor"].process(event("owner_grant"))
    assert env["provider"].sent == [] and env["history"] == []


# --- storm prevention and idempotency ----------------------------------------------------------


def test_cooldown_suppresses_repeat_alert_for_same_finding(env):
    p = env["processor"]
    p.process(public := event("public_bucket", event_id="e1"))
    removal = public.model_copy(
        update={
            "event_id": "e2",
            "after_state": {
                "delta_source": "policyDelta",
                "binding_deltas": [{**public.after_state["binding_deltas"][0], "action": "REMOVE"}],
            },
        }
    )
    p.process(removal)
    env["clock"].now = T0 + timedelta(minutes=30)
    p.process(public.model_copy(update={"event_id": "e3"}))  # REOPENED within cooldown
    assert len(env["provider"].sent) == 1
    assert [r["reason"] for r in env["history"] if r["status"] == "SUPPRESSED"] == ["cooldown"]

    env["clock"].now = T0 + timedelta(hours=7)  # cooldown over
    p.process(removal.model_copy(update={"event_id": "e4"}))
    p.process(public.model_copy(update={"event_id": "e5"}))
    assert len(env["provider"].sent) == 2


def test_redelivered_event_is_not_alerted_twice(env):
    e = event("owner_grant", event_id="same")
    outcome = env["processor"].process(e)
    changes = FindingManager(env["store"]).record(e, outcome.result.scored, outcome.result.context)
    assert changes == []  # finding manager is idempotent
    # even if the same changes reached the alert manager again, the per-event claim blocks it
    from findings.manager import FindingChange

    again = [FindingChange("created", f, "same") for f in env["store"].findings.values()]
    env["alerts"].on_changes(e, again)
    assert len(env["provider"].sent) == 1


def test_hourly_rate_limit(env):
    env["alerts"].policy = replace(env["alerts"].policy, max_per_hour=2)
    for i in range(4):
        fw = event("public_ssh_firewall", event_id=f"fw-{i}")
        env["processor"].process(
            fw.model_copy(update={"resource_name": f"projects/{PROJECT}/global/firewalls/fw-{i}"})
        )
    assert len(env["provider"].sent) == 2
    assert sum(r["reason"] == "rate limit" for r in env["history"]) == 2


def test_delivery_failure_is_recorded_not_raised(env):
    env["alerts"].providers = [FakeProvider(fail=True)]
    outcome = env["processor"].process(event("owner_grant"))
    assert outcome.result is not None  # processing completed
    assert {r["status"] for r in env["history"]} == {"FAILED"}
    assert env["store"].findings  # findings persisted despite the failure


def test_unexpected_alerting_error_never_breaks_processing(env):
    class Exploding:
        def claim(self, *a):
            raise RuntimeError("firestore down")

        def in_cooldown(self, *a):
            return False

        def record(self, *a):
            pass

    env["alerts"].state = Exploding()
    assert env["processor"].process(event("owner_grant")).result is not None


# --- providers ---------------------------------------------------------------------------------


def message():
    item = AlertItem(
        "f-1",
        "STORAGE-001",
        "Bucket publicly accessible",
        "HIGH",
        71.5,
        65.0,
        "allUsers",
        "projects/_/buckets/b",
        "production",
        ["Exposure 100 x 0.2"],
        "Remove allUsers",
        "https://dash/findings/f-1",
        "created",
        False,
    )
    return AlertMessage("evt-1", "storage.setIamPermissions", "admin@example.test", [item])


def test_slack_payload_and_url_validation():
    with pytest.raises(ValueError):
        SlackProvider("https://evil.example.test/hook")
    payload = SlackProvider("https://hooks.slack.com/services/T/B/x").payload(message())
    assert payload["text"].startswith("[SecMon HIGH]")
    assert "Open in dashboard" in json.dumps(payload)


def test_email_message_build_and_validation():
    with pytest.raises(ValueError):
        EmailProvider("smtp.example.test", 587, "u", "p", "", ["a@b"])
    email = EmailProvider(
        "smtp.example.test", 587, "u", "p", "secmon@example.test", ["sec@example.test"]
    ).build(message())
    assert email["Subject"].startswith("[SecMon HIGH]") and "allUsers" in email.get_content()


def test_email_send_uses_starttls_and_login(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self):
            calls.append("starttls")

        def login(self, u, p):
            calls.append(("login", u))

        def send_message(self, m):
            calls.append("send")

    monkeypatch.setattr("alerting.providers.smtplib.SMTP", FakeSMTP)
    EmailProvider("smtp.example.test", 587, "user", "secret", "f@x", ["t@x"]).send(message())
    assert calls == [("connect", "smtp.example.test", 587), "starttls", ("login", "user"), "send"]


def test_provider_selection_defaults_to_log():
    assert [p.channel for p in build_providers(Settings())] == ["log"]
    s = Settings(
        alert_slack_webhook_url="https://hooks.slack.com/services/T/B/x",
        alert_smtp_host="smtp.example.test",
        alert_email_from="f@x",
        alert_email_to="a@x, b@x",
    )
    assert [p.channel for p in build_providers(s)] == ["slack", "email"]


def test_log_provider_never_fails():
    LogProvider().send(message())


# --- API ---------------------------------------------------------------------------------------


def test_api_alerts_and_finding_detail(monkeypatch):
    from api.main import app
    from common.config import get_settings

    monkeypatch.setenv("AUTH_MODE", "local")
    get_settings.cache_clear()
    client = TestClient(app)
    alerts = client.get("/api/alerts").json()
    assert {a["status"] for a in alerts} == {"LOGGED", "QUEUED"}
    fid = next(a["finding_id"] for a in alerts if a["status"] == "LOGGED")
    detail = client.get(f"/api/findings/{fid}").json()
    assert detail["alerts"] and detail["alerts"][0]["channel"] == "log"
    latency = client.get("/api/analytics/latency").json()
    assert latency["ALERTS_SYNTHETIC"]["event_to_alert"]["n"] == 8


def test_send_test_reports_each_channel(env):
    env["alerts"].providers = [FakeProvider("email"), FakeProvider("slack", fail=True)]
    result = env["alerts"].send_test()
    assert result == {"channels": {"email": "SENT", "slack": "FAILED"}}
    assert env["alerts"].providers[0].sent[0].subject.startswith("[SecMon LOW] Test alert")


def test_policy_dataclass_defaults():
    assert AlertPolicy().max_per_hour == 20
