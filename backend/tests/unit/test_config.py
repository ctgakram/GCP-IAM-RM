import pytest
from pydantic import ValidationError

from common.config import Settings, SeverityThresholds


def test_remediation_is_disabled_and_dry_run_by_default():
    settings = Settings()
    assert settings.remediation_enabled is False
    assert settings.dry_run is True
    assert settings.remediation_can_execute is False


def test_remediation_needs_both_switches_to_execute(monkeypatch):
    monkeypatch.setenv("REMEDIATION_ENABLED", "true")
    assert Settings().remediation_can_execute is False  # dry-run still on

    monkeypatch.setenv("DRY_RUN", "false")
    assert Settings().remediation_can_execute is True


def test_default_research_parameters():
    settings = Settings()
    assert settings.service_account_key_max_age_days == 90
    assert settings.severity_thresholds == SeverityThresholds(medium=25, high=50, critical=75)


def test_thresholds_are_configurable(monkeypatch):
    monkeypatch.setenv("RISK_THRESHOLD_HIGH", "60")
    assert Settings().severity_thresholds.high == 60


def test_unordered_thresholds_rejected(monkeypatch):
    monkeypatch.setenv("RISK_THRESHOLD_HIGH", "80")  # above critical (75)
    with pytest.raises(ValidationError):
        Settings()


def test_lab_mode_requires_project_and_region(monkeypatch):
    monkeypatch.setenv("APP_ENV", "lab")
    with pytest.raises(ValidationError):
        Settings()

    monkeypatch.setenv("GCP_PROJECT_ID", "my-lab-project")
    monkeypatch.setenv("GCP_REGION", "us-central1")
    assert Settings().gcp_project_id == "my-lab-project"


def test_cors_origins_parsed_from_comma_list(monkeypatch):
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000, https://dash.example.test")
    assert Settings().cors_origins == ["http://localhost:3000", "https://dash.example.test"]
