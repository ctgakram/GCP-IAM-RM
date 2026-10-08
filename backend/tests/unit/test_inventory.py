"""Cloud Asset Inventory snapshot events, evaluated by the real rules and config."""

from datetime import UTC, datetime, timedelta

import pytest

from common.config import Settings
from inventory.scanner import (
    FIREWALL_ASSET,
    KEY_ASSET,
    iam_policy_events,
    resource_events,
    translate_resource,
)
from models.enums import EventSource
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher

PROJECT, NUMBER = "lab-project", "416553306514"
NOW = datetime(2026, 10, 8, 10, 30, tzinfo=UTC)


@pytest.fixture(scope="module")
def evaluate():
    settings = Settings(gcp_project_id=PROJECT, gcp_project_number=NUMBER)
    config = load_platform_config(settings.config_dir)
    engine = build_rule_engine(settings, config)
    enricher = ContextEnricher(AssetClassifier(config.assets))
    return lambda event: {m.rule_id for m in engine.evaluate(event, enricher.enrich(event))}


@pytest.mark.parametrize(
    ("asset", "expected"),
    [
        (f"//cloudresourcemanager.googleapis.com/projects/{NUMBER}",
         (f"projects/{PROJECT}", "project")),
        ("//storage.googleapis.com/my-bucket", ("projects/_/buckets/my-bucket", "gcs_bucket")),
        (f"//compute.googleapis.com/projects/{PROJECT}/global/firewalls/default-allow-ssh",
         (f"projects/{PROJECT}/global/firewalls/default-allow-ssh", "gce_firewall_rule")),
        (f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/a@b/keys/k1",
         (f"projects/{PROJECT}/serviceAccounts/a@b/keys/k1", "service_account")),
    ],
)
def test_resource_names_match_audit_log_style(asset, expected):
    assert translate_resource(asset, PROJECT, NUMBER)[:2] == expected


def project_policy(*bindings):
    return [{"resource": f"//cloudresourcemanager.googleapis.com/projects/{NUMBER}",
             "policy": {"bindings": [{"role": r, "members": m} for r, m in bindings]}}]


def test_defaults_created_without_audit_logs_are_detected(evaluate):
    """The two defaults observed in the lab when Compute Engine was enabled."""
    compute_sa = f"serviceAccount:{NUMBER}-compute@developer.gserviceaccount.com"
    policies = project_policy(("roles/editor", [compute_sa]))
    [policy] = iam_policy_events(policies, PROJECT, NUMBER, NOW)
    assert policy.source == EventSource.ASSET_INVENTORY
    assert evaluate(policy) == {"IAM-002"}  # internal SA: no IAM-004

    firewall = {"name": "default-allow-ssh", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}
    [fw] = resource_events(
        [{"name": f"//compute.googleapis.com/projects/{PROJECT}/global/firewalls/default-allow-ssh",
          "asset_type": FIREWALL_ASSET, "data": firewall}], PROJECT, NUMBER, NOW)
    assert evaluate(fw) == {"NET-001"}


def test_owner_outside_internal_list_is_flagged_external(evaluate):
    [policy] = iam_policy_events(project_policy(("roles/owner", ["user:owner@gmail.example"])),
                                 PROJECT, NUMBER, NOW)
    assert evaluate(policy) == {"IAM-001", "IAM-004"}


def test_bucket_convenience_members_are_internal(evaluate):
    policies = [{"resource": "//storage.googleapis.com/lab-project-data", "policy": {"bindings": [
        {"role": "roles/storage.legacyBucketOwner",
         "members": [f"projectOwner:{PROJECT}", f"projectEditor:{PROJECT}"]}]}}]
    [event] = iam_policy_events(policies, PROJECT, NUMBER, NOW)
    assert evaluate(event) == set()


def test_old_user_managed_key_is_detected_but_system_managed_is_not(evaluate):
    def key(key_type, age_days):
        created = (datetime.now(UTC) - timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        name = f"//iam.googleapis.com/projects/{PROJECT}/serviceAccounts/a@x/keys/{key_type}"
        return {"name": name, "asset_type": KEY_ASSET,
                "data": {"validAfterTime": created, "keyType": key_type}}

    old_user, old_system, new_user = resource_events(
        [key("USER_MANAGED", 120), key("SYSTEM_MANAGED", 400), key("USER_MANAGED", 5)],
        PROJECT, NUMBER, NOW)
    assert evaluate(old_user) == {"SA-001"}
    assert evaluate(old_system) == set()
    assert evaluate(new_user) == set()


def test_unchanged_state_gives_the_same_event_id():
    a = iam_policy_events(project_policy(("roles/viewer", ["user:x@y"])), PROJECT, NUMBER, NOW)
    b = iam_policy_events(project_policy(("roles/viewer", ["user:x@y"])), PROJECT, NUMBER,
                          NOW + timedelta(hours=1))
    c = iam_policy_events(project_policy(("roles/viewer", ["user:x@y", "user:z@y"])),
                          PROJECT, NUMBER, NOW)
    assert a[0].event_id == b[0].event_id != c[0].event_id
