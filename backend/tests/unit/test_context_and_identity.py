import pytest

from common.config import Settings
from rules.config import IdentityConfig, load_platform_config
from services.context import AssetClassifier, BucketMetadata, ContextEnricher
from services.identity import IdentityClassifier, MemberKind
from synthetic.scenarios import ScenarioContext, generate

PROJECT = "lab-project"
SA = MemberKind.SERVICE_ACCOUNT


@pytest.fixture(scope="module")
def config():
    return load_platform_config(Settings().config_dir)


@pytest.fixture
def identities():
    cfg = IdentityConfig(
        internal_emails=["akram.haider@brac.net"],
        internal_domains=["corp.example"],
        internal_service_account_patterns=["*@{project_id}.iam.gserviceaccount.com",
                                           "{project_number}-compute@developer.gserviceaccount.com"],
    )
    return IdentityClassifier(cfg, PROJECT, "42")


@pytest.mark.parametrize(
    ("member", "kind", "internal", "public"),
    [
        ("allUsers", MemberKind.ALL_USERS, False, True),
        ("allAuthenticatedUsers", MemberKind.ALL_AUTHENTICATED_USERS, False, True),
        ("user:Akram.Haider@brac.net", MemberKind.USER, True, False),
        ("user:someone@gmail.com", MemberKind.USER, False, False),
        ("group:ops@corp.example", MemberKind.GROUP, True, False),
        ("domain:corp.example", MemberKind.DOMAIN, True, False),
        ("domain:other.example", MemberKind.DOMAIN, False, False),
        (f"serviceAccount:x@{PROJECT}.iam.gserviceaccount.com", SA, True, False),
        ("serviceAccount:42-compute@developer.gserviceaccount.com", SA, True, False),
        ("serviceAccount:x@evil-project.iam.gserviceaccount.com", SA, False, False),
        ("deleted:user:akram.haider@brac.net?uid=1", MemberKind.OTHER, False, False),
        ("principal://iam.googleapis.com/locations/global/workforcePools/p/subject/s",
         MemberKind.OTHER, False, False),
    ],
)
def test_member_classification(identities, member, kind, internal, public):
    m = identities.classify(member)
    assert (m.kind, m.internal, m.is_public) == (kind, internal, public)


def test_real_identity_config_lists_the_team(config):
    assert "akram.haider@brac.net" in config.identities.internal_emails
    assert "eshkul.next@gmail.com" in config.identities.internal_emails


@pytest.mark.parametrize(
    ("scenario", "kind", "environment", "sensitivity"),
    [
        ("owner_grant", "project", "production", "high"),
        ("sensitive_resource_exposure", "gcs_bucket", "production", "critical"),
        ("public_bucket", "gcs_bucket", "production", "low"),
        ("public_ssh_firewall", "gce_firewall_rule", "production", "high"),
        ("old_service_account_key", "service_account", "production", "high"),
    ],
)
def test_classification_defaults_to_production(config, scenario, kind, environment, sensitivity):
    event = generate(scenario, ScenarioContext(project_id=PROJECT))
    ctx = ContextEnricher(AssetClassifier(config.assets)).enrich(event)
    assert (ctx.resource_kind, ctx.environment, ctx.sensitivity) == (kind, environment, sensitivity)


def test_dev_pattern_supports_experiment_5(config):
    result = AssetClassifier(config.assets).classify("gcs_bucket", "lab-dev-scratch")
    assert result["environment"] == "development"


class FakeBuckets:
    def __init__(self, meta):
        self.meta = meta
        self.calls = 0

    def get(self, bucket):
        self.calls += 1
        return self.meta


def test_live_labels_override_config_for_real_events(config):
    meta = BucketMetadata(labels={"sensitivity": "critical", "environment": "staging"},
                          public_access_prevention="enforced", public_members=())
    lookup = FakeBuckets(meta)
    event = generate("public_bucket", ScenarioContext(project_id=PROJECT)).model_copy(
        update={"source": "AUDIT_LOG"})
    ctx = ContextEnricher(AssetClassifier(config.assets), lookup).enrich(event)
    assert (ctx.sensitivity, ctx.environment) == ("critical", "staging")
    assert ctx.public_access_prevention_enforced is True
    assert "live:storage" in ctx.sources and "label:sensitivity" in ctx.sources


def test_synthetic_events_never_trigger_live_lookups(config):
    lookup = FakeBuckets(None)
    event = generate("public_bucket", ScenarioContext(project_id=PROJECT))
    ctx = ContextEnricher(AssetClassifier(config.assets), lookup).enrich(event)
    assert lookup.calls == 0
    assert ctx.public_access_prevention_enforced is None


def test_failed_lookup_falls_back_to_config(config):
    event = generate("sensitive_resource_exposure", ScenarioContext(project_id=PROJECT)).model_copy(
        update={"source": "AUDIT_LOG"})
    ctx = ContextEnricher(AssetClassifier(config.assets), FakeBuckets(None)).enrich(event)
    assert ctx.sensitivity == "critical"
    assert ctx.public_access_prevention_enforced is None
