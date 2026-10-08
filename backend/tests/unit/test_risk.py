"""Risk model tests: the real risk_model.yaml and rule configuration, no GCP."""

import pytest
from pydantic import ValidationError

from common.config import Settings
from models.enums import Severity
from risk.config import RiskModelConfig, load_risk_model
from risk.engine import RiskEngine, finding_id
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher
from services.identity import IdentityClassifier
from synthetic.experiments import experiment_5_pairs, experiment_6_ladder
from synthetic.scenarios import SCENARIOS, ScenarioContext, generate

PROJECT = "lab-project"


@pytest.fixture(scope="module")
def stack():
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number="123")
    config = load_platform_config(settings.config_dir)
    model = load_risk_model(settings.config_dir)
    identities = IdentityClassifier(config.identities, PROJECT, "123")
    return (
        build_rule_engine(settings, config),
        ContextEnricher(AssetClassifier(config.assets)),
        RiskEngine(model, config.rules, identities, settings.severity_thresholds),
        model,
    )


def score(stack, event, rule_id=None):
    rules, enricher, risk, _ = stack
    ctx = enricher.enrich(event)
    scored = risk.score_all(rules.evaluate(event, ctx), event, ctx)
    if rule_id is None:
        return scored
    return next(s for s in scored if s.match.rule_id == rule_id).assessment


# --- model configuration -------------------------------------------------------------------

def test_brief_weights_are_configured(stack):
    model = stack[3]
    assert model.weights == {
        "privilege_severity": 0.30, "exposure_severity": 0.20, "asset_sensitivity": 0.20,
        "scope_severity": 0.15, "identity_risk": 0.10, "contextual_factor": 0.05,
    }


def test_weights_must_sum_to_one(stack):
    data = stack[3].model_dump()
    data["weights"]["privilege_severity"] = 0.9
    with pytest.raises(ValidationError, match="sum to 1"):
        RiskModelConfig.model_validate(data)


def test_with_weights_renormalises(stack):
    doubled = {k: v * 2 for k, v in stack[3].weights.items()}
    assert sum(stack[3].with_weights(doubled).weights.values()) == pytest.approx(1.0)


# --- scores and explanation ----------------------------------------------------------------

@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_every_match_gets_valid_scores(stack, scenario):
    for s in score(stack, generate(scenario, ScenarioContext(project_id=PROJECT))):
        a = s.assessment
        assert 0 <= a.risk_score <= 100 and 0 <= a.baseline_score <= 100
        assert set(a.components) == set(stack[3].weights)
        assert a.risk_score == pytest.approx(
            sum(c.contribution for c in a.components.values()), abs=0.11)
        assert len(a.primary_contributors) == 3


def test_worked_example_owner_to_external_user(stack):
    """Documented in docs/risk-model.md; keep both in sync."""
    a = score(stack, generate("owner_grant", ScenarioContext(project_id=PROJECT)), "IAM-001")
    values = {k: c.value for k, c in a.components.items()}
    assert values == {
        "privilege_severity": 100,  # roles/owner
        "exposure_severity": 70,    # external principal
        "asset_sensitivity": 80,    # project: high, production
        "scope_severity": 80,       # whole project
        "identity_risk": 85,        # external user
        "contextual_factor": 100,   # external actor (lab-admin@example.test) + compound IAM-004
    }
    # 30 + 14 + 16 + 12 + 8.5 + 5 = 85.5
    assert a.risk_score == 85.5 and a.severity == Severity.CRITICAL
    assert a.baseline_score == 65 and a.baseline_severity == Severity.HIGH
    assert a.primary_contributors[0].startswith("Privilege severity 100")


def test_baseline_follows_static_rule_severity(stack):
    a = score(stack, generate("sensitive_resource_exposure", ScenarioContext(project_id=PROJECT)),
              "STORAGE-002")
    assert a.baseline_score == 90 and a.baseline_severity == Severity.CRITICAL


def test_finding_id_is_stable_per_misconfiguration(stack):
    e1 = generate("public_bucket", ScenarioContext(project_id=PROJECT))
    e2 = generate("public_bucket", ScenarioContext(project_id=PROJECT))  # new event, same state
    assert score(stack, e1)[0].finding_id == score(stack, e2)[0].finding_id
    assert finding_id("a") != finding_id("b")


def test_old_key_exposure_grows_with_age(stack):
    from datetime import UTC, datetime, timedelta

    def exposure(days):
        e = generate("old_service_account_key", ScenarioContext(project_id=PROJECT))
        created = (datetime.now(UTC) - timedelta(days=days)).isoformat()
        e = e.model_copy(update={"after_state": {"response": {
            **e.after_state["response"], "valid_after_time": created}}})
        return score(stack, e, "SA-001").components["exposure_severity"].value

    assert exposure(100) < exposure(150) < exposure(400) == 100


# --- model properties used by the experiments ------------------------------------------------

def test_experiment_5_same_baseline_context_differs(stack):
    for dev, prod in experiment_5_pairs(PROJECT):
        a_dev, a_prod = score(stack, dev.event, dev.rule_id), score(stack, prod.event, prod.rule_id)
        assert a_dev.baseline_score == a_prod.baseline_score, dev.name
        assert a_prod.risk_score > a_dev.risk_score, (dev.name, a_dev.risk_score, a_prod.risk_score)


def test_experiment_6_scores_rise_with_each_added_factor(stack):
    scores = [score(stack, c.event, c.rule_id).risk_score for c in experiment_6_ladder(PROJECT)]
    assert scores == sorted(scores) and len(set(scores)) == len(scores), scores
