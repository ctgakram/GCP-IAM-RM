"""Rule engine tests. Uses the real YAML configuration in backend/config."""

from datetime import UTC, datetime, timedelta

import pytest

from common.config import Settings
from models.context import ResourceContext
from models.enums import ChangeType, Severity
from rules.base import RuleMatch, SecurityRule
from rules.config import load_platform_config
from rules.engine import RuleEngine, build_rule_engine
from rules.network import exposed_ports
from services.context import AssetClassifier, ContextEnricher
from synthetic.scenarios import EXPECTED_RULES, SCENARIOS, ScenarioContext, generate

PROJECT = "lab-project"


@pytest.fixture(scope="module")
def config():
    return load_platform_config(Settings().config_dir)


@pytest.fixture
def engine(config):
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number="123456789")
    return build_rule_engine(settings, config)


@pytest.fixture
def enricher(config):
    return ContextEnricher(AssetClassifier(config.assets))


def run(engine, enricher, event):
    return engine.evaluate(event, enricher.enrich(event))


def rule_ids(matches):
    return {m.rule_id for m in matches}


# --- ground truth: every scenario triggers exactly its expected rules ---------------------

@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_scenario_triggers_exactly_expected_rules(engine, enricher, scenario):
    event = generate(scenario, ScenarioContext(project_id=PROJECT))
    assert rule_ids(run(engine, enricher, event)) == EXPECTED_RULES[scenario]


def test_every_rule_is_covered_by_a_scenario(engine):
    covered = set().union(*EXPECTED_RULES.values())
    assert covered == {r.rule_id for r in engine.rules}


# --- metadata attached from framework_mappings.yaml ----------------------------------------

def test_matches_carry_severity_mappings_and_guidance(engine, enricher):
    matches = run(engine, enricher, generate("sensitive_resource_exposure",
                                              ScenarioContext(project_id=PROJECT)))
    storage2 = next(m for m in matches if m.rule_id == "STORAGE-002")
    assert storage2.severity == Severity.CRITICAL
    assert storage2.recommended_action
    cis = [f for f in storage2.framework_mappings if f.framework.startswith("CIS")]
    assert cis and cis[0].control_id == "5.1" and cis[0].framework_version == "3.0"
    assert storage2.match_key.startswith("STORAGE-002|")


def test_all_framework_mappings_have_versions_and_titles(config):
    for rule_id in config.mappings.rules:
        for mapping in config.mappings.mappings_for(rule_id):
            assert mapping.framework_version and mapping.control_id and mapping.control_title


# --- individual rule edge cases --------------------------------------------------------------

def grant(role, member, resource=None, scenario="owner_grant"):
    """Re-target a synthetic grant to a different role/member/resource."""
    event = generate(scenario, ScenarioContext(project_id=PROJECT))
    state = {"delta_source": "policyDelta",
             "binding_deltas": [{"action": "ADD", "role": role, "member": member}]}
    update = {"after_state": state}
    if resource:
        update["resource_name"] = resource
    return event.model_copy(update=update)


def test_removed_bindings_do_not_match(engine, enricher):
    event = grant("roles/owner", "user:x@example.test")
    removal = {"action": "REMOVE", "role": "roles/owner", "member": "user:x@example.test"}
    event = event.model_copy(
        update={"after_state": {"delta_source": "policyDelta", "binding_deltas": [removal]}}
    )
    assert run(engine, enricher, event) == []


def test_internal_people_and_project_service_accounts_are_not_external(engine, enricher):
    for member in ["user:akram.haider@brac.net", "user:ESHKUL.NEXT@gmail.com",
                   f"serviceAccount:svc@{PROJECT}.iam.gserviceaccount.com",
                   "serviceAccount:123456789-compute@developer.gserviceaccount.com",
                   "serviceAccount:service-123456789@gcp-sa-pubsub.iam.gserviceaccount.com"]:
        matched = rule_ids(run(engine, enricher, grant("roles/editor", member)))
        assert "IAM-004" not in matched, member


def test_service_account_from_another_project_is_external(engine, enricher):
    member = "serviceAccount:svc@other-project.iam.gserviceaccount.com"
    assert "IAM-004" in rule_ids(run(engine, enricher, grant("roles/editor", member)))


def test_non_privileged_role_to_external_user_is_not_iam004(engine, enricher):
    assert run(engine, enricher, grant("roles/viewer", "user:x@example.test")) == []


def test_broad_role_on_single_bucket_is_not_project_scope(engine, enricher):
    event = grant("roles/storage.admin", "user:akram.haider@brac.net",
                  resource=f"projects/_/buckets/{PROJECT}-data", scenario="public_bucket")
    assert "IAM-003" not in rule_ids(run(engine, enricher, event))


def test_full_policy_without_delta_is_marked_inferred(engine, enricher):
    event = grant("roles/owner", "user:x@example.test").model_copy(update={"after_state": {
        "delta_source": "request_policy",
        "requested_bindings": [{"role": "roles/owner", "members": ["user:x@example.test"]}]}})
    owner = next(m for m in run(engine, enricher, event) if m.rule_id == "IAM-001")
    assert owner.evidence["inferred_from_full_policy"] is True


def test_public_bucket_with_pap_enforced_is_not_reported(engine, config):
    event = generate("public_bucket", ScenarioContext(project_id=PROJECT))
    ctx = ContextEnricher(AssetClassifier(config.assets)).enrich(event).model_copy(
        update={"public_access_prevention_enforced": True})
    assert engine.evaluate(event, ctx) == []


def test_bucket_update_checks_current_public_state(engine, config):
    event = generate("public_bucket", ScenarioContext(project_id=PROJECT)).model_copy(
        update={"method_name": "storage.buckets.update", "change_type": ChangeType.UPDATE,
                "after_state": None})
    ctx = ContextEnricher(AssetClassifier(config.assets)).enrich(event).model_copy(
        update={"public_access_prevention_enforced": False, "current_public_members": ["allUsers"]})
    matches = engine.evaluate(event, ctx)
    assert rule_ids(matches) == {"STORAGE-001"}
    assert matches[0].evidence["detected_via"].startswith("bucket state")


def test_key_younger_than_threshold_is_fine(engine, enricher):
    event = generate("old_service_account_key", ScenarioContext(project_id=PROJECT))
    young = (datetime.now(UTC) - timedelta(days=10)).isoformat()
    event = event.model_copy(update={"after_state": {"response": {
        **event.after_state["response"], "valid_after_time": young}}})
    assert run(engine, enricher, event) == []


def test_system_managed_keys_are_ignored(engine, enricher):
    event = generate("old_service_account_key", ScenarioContext(project_id=PROJECT))
    event = event.model_copy(update={"after_state": {"response": {
        **event.after_state["response"], "key_type": "SYSTEM_MANAGED"}}})
    assert run(engine, enricher, event) == []


ANY = {"sourceRanges": ["0.0.0.0/0"]}
TCP = "tcp"


@pytest.mark.parametrize(
    ("firewall", "expected"),
    [
        ({"sourceRanges": ["10.0.0.0/8"], "allowed": [{"IPProtocol": TCP, "ports": ["22"]}]},
         False),
        ({**ANY, "allowed": [{"IPProtocol": TCP, "ports": ["443"]}]}, False),
        ({**ANY, "allowed": [{"IPProtocol": TCP, "ports": ["3000-4000"]}]}, True),
        ({**ANY, "allowed": [{"IPProtocol": "all"}]}, True),
        ({**ANY, "allowed": [{"IPProtocol": TCP}]}, True),
        ({**ANY, "direction": "EGRESS", "allowed": [{"IPProtocol": "all"}]}, False),
        ({**ANY, "disabled": True, "allowed": [{"IPProtocol": "all"}]}, False),
        ({"source_ranges": ["::/0"], "allowed": [{"ip_protocol": TCP, "ports": ["3389"]}]}, True),
    ],
    ids=["internal-range", "https-only", "range-covers-3389", "all-protocols", "all-tcp-ports",
         "egress", "disabled", "snake-case-ipv6-rdp"],
)
def test_firewall_cases(engine, enricher, firewall, expected):
    event = generate("public_ssh_firewall", ScenarioContext(project_id=PROJECT))
    event = event.model_copy(update={"after_state": {"firewall": {"name": "fw", **firewall}}})
    assert (rule_ids(run(engine, enricher, event)) == {"NET-001"}) is expected


def test_exposed_ports_reports_specific_ports():
    fw = {"allowed": [{"IPProtocol": "tcp", "ports": ["22", "80", "3389"]}]}
    assert exposed_ports(fw, [22, 3389]) == ["tcp:22", "tcp:3389"]


# --- engine robustness ----------------------------------------------------------------------

class _BrokenRule(SecurityRule):
    rule_id = "IAM-001"
    name = "broken"
    description = "always raises"

    def applies(self, event, context):
        return True

    def evaluate(self, event, context):
        raise RuntimeError("bug in rule")


class _OkRule(_BrokenRule):
    rule_id = "IAM-002"

    def evaluate(self, event, context):
        return [RuleMatch(rule_id="IAM-002", title="t", description="d", resource="r")]


def test_failing_rule_does_not_stop_other_rules(config, caplog):
    engine = RuleEngine([_BrokenRule(), _OkRule()], config.mappings)
    event = generate("owner_grant")
    matches = engine.evaluate(event, ResourceContext(resource_name=event.resource_name))
    assert rule_ids(matches) == {"IAM-002"}
    assert any("rule evaluation failed" in r.message for r in caplog.records)


def test_rule_without_mapping_is_rejected(config):
    class Unmapped(_OkRule):
        rule_id = "XYZ-999"

    with pytest.raises(ValueError, match="XYZ-999"):
        RuleEngine([Unmapped()], config.mappings)
