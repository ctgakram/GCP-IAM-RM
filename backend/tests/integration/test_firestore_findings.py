"""FirestoreFindingStore against the Firestore emulator: full pipeline -> findings."""

from datetime import UTC, datetime, timedelta

from analyzer.dedup import InMemoryProcessedEventStore
from analyzer.processor import EventProcessor
from analyzer.sinks import FindingSink
from common.config import Settings
from findings.manager import FindingManager
from models.enums import FindingStatus
from repositories.findings import FirestoreFindingStore
from risk.config import load_risk_model
from risk.engine import RiskEngine
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher
from services.identity import IdentityClassifier
from synthetic.scenarios import ScenarioContext, generate
from tests.integration.conftest import PROJECT


def test_findings_round_trip_through_firestore(firestore_emulator, unique):
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number="1")
    config = load_platform_config(settings.config_dir)
    store = FirestoreFindingStore(PROJECT, "(default)")
    processor = EventProcessor(
        InMemoryProcessedEventStore(),
        [FindingSink(FindingManager(store), store)],
        enricher=ContextEnricher(AssetClassifier(config.assets)),
        rules=build_rule_engine(settings, config),
        scorer=RiskEngine(load_risk_model(settings.config_dir), config.rules,
                          IdentityClassifier(config.identities, PROJECT, "1"),
                          settings.severity_thresholds),
    )
    t0 = datetime.now(UTC).replace(microsecond=0)
    ctx = ScenarioContext(project_id=f"it-{unique}", now=t0)
    event = generate("public_bucket", ctx)
    processor.process(event)

    [finding] = store.by_resource(event.resource_name)
    assert finding.status == FindingStatus.OPEN
    assert finding.first_seen == t0
    assert finding.risk.components["exposure_severity"].value == 100
    assert finding.risk.primary_contributors

    removal = event.model_copy(update={
        "event_id": f"rm-{unique}", "event_time": t0 + timedelta(minutes=2),
        "after_state": {"delta_source": "policyDelta", "binding_deltas": [
            {**event.after_state["binding_deltas"][0], "action": "REMOVE"}]}})
    processor.process(removal)

    resolved = store.get(finding.finding_id)
    assert resolved.status == FindingStatus.RESOLVED
    assert resolved.resolved_at == t0 + timedelta(minutes=2)
    assert finding.finding_id in {
        f.finding_id for f in store.list(status=[FindingStatus.RESOLVED])}
