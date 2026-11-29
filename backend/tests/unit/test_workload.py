import pytest

from common.config import Settings
from risk.config import load_risk_model
from risk.engine import RiskEngine
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher
from services.identity import IdentityClassifier
from synthetic.scenarios import SCENARIOS, ScenarioContext, generate
from synthetic.workload import bench_event_id, build_batch, make_unique

PROJECT = "my-lab"
CTX = ScenarioContext(project_id=PROJECT)


@pytest.fixture(scope="module")
def score():
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number="123")
    config = load_platform_config(settings.config_dir)
    rules = build_rule_engine(settings, config)
    enricher = ContextEnricher(AssetClassifier(config.assets))
    risk = RiskEngine(
        load_risk_model(settings.config_dir),
        config.rules,
        IdentityClassifier(config.identities, PROJECT, "123"),
        settings.severity_thresholds,
    )

    def _score(event):
        ctx = enricher.enrich(event)
        return sorted(
            (s.match.rule_id, s.assessment.risk_score, s.assessment.baseline_score)
            for s in risk.score_all(rules.evaluate(event, ctx), event, ctx)
        )

    return _score


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_unique_event_matches_and_scores_like_its_scenario(name, score):
    base = generate(name, CTX, event_id="x")
    unique = make_unique(base, name, "b1-00042")
    assert unique.event_id == "x"
    assert unique.model_dump_json() != base.model_dump_json()
    assert "b1-00042" in unique.model_dump_json()
    assert score(unique) == score(base)


def test_unique_batch_has_distinct_ids_and_resources():
    batch = build_batch(110, "r1", CTX, "unique")
    assert [b.event.event_id for b in batch] == [bench_event_id("r1", i) for i in range(110)]
    keys = {(b.event.resource_name, b.event.model_dump_json()) for b in batch}
    assert len(keys) == 110
    assert {b.scenario for b in batch} == set(SCENARIOS)  # cycles through every scenario


def test_repeat_batch_reuses_the_same_principal_and_resource():
    batch = build_batch(22, "r1", CTX, "repeat")
    first, again = batch[0].event, batch[11].event
    assert batch[0].scenario == batch[11].scenario
    assert first.resource_name == again.resource_name
    assert first.after_state == again.after_state
    assert first.event_id != again.event_id
    assert "br1" in first.model_dump_json()  # tagged per run: never the lab's demo findings
    assert generate(batch[0].scenario, CTX).resource_name != first.resource_name or (
        generate(batch[0].scenario, CTX).after_state != first.after_state
    )


@pytest.mark.parametrize(("rate", "expected"), [(0.0, 0), (0.05, 5), (0.1, 10), (1.0, 100)])
def test_duplicate_share(rate, expected):
    assert sum(b.duplicate for b in build_batch(100, "r1", CTX, duplicate_rate=rate)) == expected


@pytest.mark.parametrize(("size", "rate"), [(0, 0.0), (10, -0.1), (10, 1.5)])
def test_invalid_arguments(size, rate):
    with pytest.raises(ValueError):
        build_batch(size, "r1", CTX, duplicate_rate=rate)
