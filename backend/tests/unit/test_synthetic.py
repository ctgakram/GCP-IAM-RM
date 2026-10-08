import pytest

from models.enums import EventSource
from models.events import NormalizedSecurityEvent
from synthetic.scenarios import EXPECTED_RULES, SCENARIOS, ScenarioContext, generate

# The 7 scenarios named in the brief (section 31); more were added in Phase 4 so every
# rule and a negative control are covered.
BRIEF_SCENARIOS = {
    "owner_grant",
    "editor_grant",
    "public_bucket",
    "external_principal",
    "old_service_account_key",
    "sensitive_resource_exposure",
    "broad_role_scope",
}


def test_all_brief_scenarios_exist():
    assert BRIEF_SCENARIOS <= set(SCENARIOS)


def test_every_scenario_has_ground_truth_labels():
    assert set(EXPECTED_RULES) == set(SCENARIOS)
    assert EXPECTED_RULES["benign_bucket_reader"] == set()  # negative control


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_events_are_valid_and_marked_synthetic(name):
    event = generate(name, ScenarioContext(project_id="my-lab"))
    assert event.source == EventSource.SYNTHETIC
    assert event.project_id == "my-lab"
    assert event.raw_event_reference.startswith(f"synthetic:{name}:")
    assert event.event_id.startswith(f"syn-{name}-")
    # round-trips through JSON exactly as it does over Pub/Sub
    assert NormalizedSecurityEvent.model_validate_json(event.model_dump_json()) == event


def test_event_ids_are_unique_unless_fixed():
    assert generate("owner_grant").event_id != generate("owner_grant").event_id
    assert generate("owner_grant", event_id="fixed").event_id == "fixed"


def test_unknown_scenario_is_rejected():
    with pytest.raises(ValueError, match="unknown scenario"):
        generate("nope")
