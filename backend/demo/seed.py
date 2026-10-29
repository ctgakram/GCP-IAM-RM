"""Demo findings produced by the REAL rules and risk model (brief section 56).

The brief asks for 3 critical, 5 high, 8 medium and 5 low findings. Every demo finding here
comes from a synthetic event run through the actual pipeline, so its score, severity and
"Why this score?" explanation are genuine model output. Nothing is hand-set.

A pool of candidate events (development and production contexts, different principals) is
generated, and the requested number per severity is selected from what the model produces.
If the model cannot produce a severity (ctx-1.0 rarely scores a rule violation below 25), the
shortfall is reported rather than faked.

All demo events are source=SYNTHETIC with raw_event_reference "synthetic:demo-...", so demo
findings carry synthetic=true and can never be confused with real ones.
"""

from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from alerting.manager import AlertManager, load_policy
from alerting.providers import LogProvider
from alerting.state import InMemoryAlertStateStore
from analyzer.dedup import InMemoryProcessedEventStore
from analyzer.processor import EventProcessor
from analyzer.sinks import FindingSink, InMemoryEventSink, risk_rows
from common.config import Settings
from findings.manager import FindingManager
from models.enums import Severity
from models.events import NormalizedSecurityEvent
from remediation.actions import BucketState, InMemoryBucketIam
from remediation.dispatch import InlineDispatcher
from remediation.engine import RemediationEngine
from remediation.policy import ActionPolicy, RequiredLabel, bucket_name, load_remediation_policy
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

TARGET = {Severity.CRITICAL: 3, Severity.HIGH: 5, Severity.MEDIUM: 8, Severity.LOW: 5}


@dataclass
class DemoDataset:
    store: InMemoryFindingStore
    events: list[dict]  # rows as in BigQuery `events`
    risk: list[dict]  # rows as in BigQuery `risk_history`
    history: list[dict]  # rows as in BigQuery `findings_history`
    selected_events: list[NormalizedSecurityEvent]
    alert_state: InMemoryAlertStateStore = field(default_factory=InMemoryAlertStateStore)
    achieved: dict[str, int] = field(default_factory=dict)
    shortfall: dict[str, int] = field(default_factory=dict)
    remediations: InMemoryRemediationStore = field(default_factory=InMemoryRemediationStore)
    remediation_engine: RemediationEngine | None = None


def _grant(base, eid, when, resource, role, member, actor=None):
    update = {
        "event_id": eid,
        "event_time": when,
        "receive_time": when + timedelta(seconds=4),
        "resource_name": resource,
        "raw_event_reference": f"synthetic:demo-{base.raw_event_reference.split(':')[1]}:{eid}",
        "after_state": {
            "delta_source": "policyDelta",
            "binding_deltas": [{"action": "ADD", "role": role, "member": member}],
        },
    }
    if actor:
        update["principal_email"] = actor
    return base.model_copy(update=update)


def candidate_events(project: str, now: datetime) -> list[NormalizedSecurityEvent]:
    """A varied pool across contexts; times spread over the last 14 days."""
    ctx = ScenarioContext(project_id=project, now=now)
    bucket = generate("public_bucket", ctx)
    proj = generate("editor_grant", ctx)
    out: list[NormalizedSecurityEvent] = []
    n = 0

    def when():
        nonlocal n
        n += 1
        return now - timedelta(hours=7 * n)

    teams = ["analytics", "billing", "ml", "web", "etl", "reports", "media", "backup-dev"]
    # MEDIUM-range candidates: development assets
    for t in teams:
        out.append(
            _grant(
                bucket,
                f"demo-dev-bucket-{t}",
                when(),
                f"projects/_/buckets/{project}-dev-{t}",
                "roles/storage.legacyBucketReader",
                "allAuthenticatedUsers",
            )
        )
        out.append(
            _grant(
                proj,
                f"demo-dev-editor-{t}",
                when(),
                f"projects/{t}-dev",
                "roles/editor",
                f"serviceAccount:{t}-job@{project}.iam.gserviceaccount.com",
                actor=f"deployer@{project}.iam.gserviceaccount.com",
            )
        )
    # HIGH-range candidates: production, internal identities
    for t in teams[:6]:
        out.append(
            _grant(
                proj,
                f"demo-prod-editor-{t}",
                when(),
                f"projects/{project}",
                "roles/editor",
                f"serviceAccount:{t}-svc@{project}.iam.gserviceaccount.com",
                actor=f"deployer@{project}.iam.gserviceaccount.com",
            )
        )
        out.append(
            _grant(
                bucket,
                f"demo-prod-bucket-{t}",
                when(),
                f"projects/_/buckets/{project}-{t}-test",
                "roles/storage.objectViewer",
                "allUsers",
            )
        )
    # CRITICAL-range candidates: production + external/compound
    for i, who in enumerate(
        ["contractor@external-partner.test", "intern@gmail.example", "auditor@consultancy.test"]
    ):
        out.append(
            _grant(
                proj,
                f"demo-ext-owner-{i}",
                when(),
                f"projects/{project}",
                "roles/owner",
                f"user:{who}",
                actor="lab-admin@example.test",
            )
        )
    for name in ("allow-ssh-from-anywhere", "allow-rdp-vendor"):
        fw = generate("public_ssh_firewall", ctx)
        port = "3389" if "rdp" in name else "22"
        out.append(
            fw.model_copy(
                update={
                    "event_id": f"demo-fw-{name}",
                    "event_time": when(),
                    "resource_name": f"projects/{project}/global/firewalls/{name}",
                    "raw_event_reference": f"synthetic:demo-public_ssh_firewall:demo-fw-{name}",
                    "after_state": {
                        "firewall": {
                            **fw.after_state["firewall"],
                            "name": name,
                            "allowed": [{"IPProtocol": "tcp", "ports": [port]}],
                        }
                    },
                }
            )
        )
    return out


def build_demo_dataset(project: str = "secmon-demo", now: datetime | None = None) -> DemoDataset:
    now = now or datetime.now(UTC).replace(microsecond=0)
    settings = Settings(gcp_project_id=project, gcp_project_number="000000000000")
    config = load_platform_config(settings.config_dir)
    identities = IdentityClassifier(config.identities, project, settings.gcp_project_number)
    rules = build_rule_engine(settings, config)
    enricher = ContextEnricher(AssetClassifier(config.assets))
    risk = RiskEngine(
        load_risk_model(settings.config_dir), config.rules, identities, settings.severity_thresholds
    )

    # 1. Score every candidate; accept an event only if ALL the findings it creates still fit
    #    the per-severity targets (one event can create several findings, e.g. IAM-001 + IAM-004).
    picked: list[NormalizedSecurityEvent] = []
    taken = Counter()
    for event in candidate_events(project, now):
        context = enricher.enrich(event)
        scored = risk.score_all(rules.evaluate(event, context), event, context)
        if not scored:
            continue
        new = Counter(s.assessment.severity for s in scored)
        if all(taken[sev] + k <= TARGET[sev] for sev, k in new.items()):
            taken.update(new)
            picked.append(event)

    # 2. Run the selected events through the full pipeline into an in-memory store.
    store, events, history = InMemoryFindingStore(), InMemoryEventSink(), _Collector()
    # Demo alerts go to the log channel only; synthetic findings alert in the demo so the
    # dashboard can show the alert step of the timeline.
    alert_state = InMemoryAlertStateStore()
    alerts = AlertManager(
        [LogProvider()],
        alert_state,
        replace(load_policy(settings.config_dir), include_synthetic=True),
        "http://localhost:3000",
    )
    remediations, engine, proposer = _demo_remediation(settings, store, picked)
    processor = EventProcessor(
        InMemoryProcessedEventStore(),
        [events, FindingSink(FindingManager(store), store, history, listeners=[alerts, proposer])],
        enricher=enricher,
        rules=rules,
        scorer=risk,
    )
    risk_out: list[dict] = []
    for event in sorted(picked, key=lambda e: e.event_time):
        outcome = processor.process(event)
        risk_out.extend(risk_rows(outcome.result))

    achieved = Counter(f.severity.value for f in store.findings.values())
    shortfall = {
        s.value: TARGET[s] - achieved[s.value] for s in TARGET if achieved[s.value] < TARGET[s]
    }
    return DemoDataset(
        store,
        events.rows,
        risk_out,
        history.rows,
        picked,
        alert_state,
        dict(achieved),
        shortfall,
        remediations,
        engine,
    )


def _demo_remediation(settings: Settings, store: InMemoryFindingStore, picked):
    """Offline remediation: the real proposer and engine against in-memory buckets.

    DEMO-ONLY policy: synthetic findings are allowed and the demo's `*-test` buckets are
    allowlisted (the lab policy allows neither). Execution follows the same switches as the
    lab (REMEDIATION_ENABLED / DRY_RUN), so by default an approval ends as BLOCKED.
    """
    base = load_remediation_policy(settings.config_dir)
    label = RequiredLabel(key="secmon-remediation", value="allowed")
    policy = base.model_copy(
        update={
            "allow_synthetic": True,
            "actions": {
                "STORAGE-001": ActionPolicy(
                    action="storage.remove_public_member",
                    allowed_resource_patterns=["*-test"],
                    required_label=label,
                )
            },
        }
    )
    buckets = InMemoryBucketIam()
    for e in picked:
        name = bucket_name(e.resource_name)
        if name and name.endswith("-test"):
            deltas = (e.after_state or {}).get("binding_deltas") or []
            buckets.buckets[name] = BucketState(
                {label.key: label.value},
                [{"role": d["role"], "members": [d["member"]]} for d in deltas],
                "1",
            )
    remediations = InMemoryRemediationStore()
    from api.auth import load_access

    admins = {e for e, r in load_access(settings.config_dir).items() if r == "admin"}
    engine = RemediationEngine(
        remediations, store, policy, buckets, settings.remediation_can_execute, admins
    )
    proposer = RemediationProposer(remediations, policy, InlineDispatcher(engine))
    return remediations, engine, proposer


class _Collector:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def write(self, rows: list[dict]) -> None:
        self.rows.extend(rows)
