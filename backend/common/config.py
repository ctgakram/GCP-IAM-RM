"""Centralised application configuration (project brief section 49).

Every value is read from environment variables (or a local ``.env`` file). The
safety-critical defaults -- remediation disabled and dry-run enabled -- live here
and are covered by unit tests so they cannot silently change.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class SeverityThresholds(BaseModel):
    """Lower bounds (inclusive) of each severity band on the 0-100 risk scale."""

    medium: float = Field(default=25, gt=0, lt=100)
    high: float = Field(default=50, gt=0, lt=100)
    critical: float = Field(default=75, gt=0, le=100)

    @model_validator(mode="after")
    def _ordered(self) -> "SeverityThresholds":
        if not (self.medium < self.high < self.critical):
            raise ValueError("severity thresholds must satisfy medium < high < critical")
        return self


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: Literal["local", "lab"] = "local"

    gcp_project_id: str = ""
    gcp_project_number: str = ""
    gcp_region: str = ""

    # Directory with the data-driven YAML configuration (rules, identities, assets, mappings).
    config_dir: str = str(Path(__file__).resolve().parent.parent / "config")

    pubsub_topic: str = "security-events"
    pubsub_subscription: str = "security-events-analyzer"
    pubsub_dead_letter_topic: str = "security-events-dead-letter"
    # Scheduled replay of dead-lettered events (analyzer/replay.py, D83); off unless enabled.
    dead_letter_replay_enabled: bool = False
    pubsub_dead_letter_subscription: str = "security-events-dead-letter-inspect"
    dead_letter_max_replays: int = Field(default=3, ge=1, le=10)
    firestore_database: str = "(default)"
    bigquery_dataset: str = "security_monitor"

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # Remediation safety switches -- disabled / dry-run by default (brief section 3).
    remediation_enabled: bool = False
    dry_run: bool = True
    remediation_topic: str = "remediation-requests"

    risk_threshold_medium: float = 25
    risk_threshold_high: float = 50
    risk_threshold_critical: float = 75

    service_account_key_max_age_days: int = Field(default=90, ge=1)

    # Analyzer deduplication: how long a claim blocks redeliveries before it is
    # considered abandoned, and how long processed-event markers are kept.
    dedup_lease_seconds: int = Field(default=120, ge=10)
    processed_event_ttl_days: int = Field(default=30, ge=1)

    # Part of every inventory snapshot's event ID. Unchanged state is deduplicated across
    # scans; bump the epoch to force one full re-evaluation (e.g. after rule changes).
    inventory_epoch: str = "2"

    cors_allowed_origins: str = "http://localhost:3000"

    # Alerting channels (alerting/). A channel is active only when fully configured; with no
    # channel configured, alerts go to the log channel (recorded, not delivered).
    dashboard_url: str = "http://localhost:3000"
    alert_include_synthetic: bool | None = None  # overrides alerting.yaml when set
    alert_slack_webhook_url: str = ""  # secret (Secret Manager in the cloud)
    alert_smtp_host: str = ""
    alert_smtp_port: int = 587
    alert_smtp_username: str = ""
    alert_smtp_password: str = ""  # secret (Secret Manager in the cloud)
    alert_email_from: str = ""
    alert_email_to: str = ""  # comma-separated

    # API authentication (api/auth.py). "iap" in the cloud; "local" only on a laptop.
    auth_mode: Literal["iap", "local"] = "iap"
    iap_audience: str = ""  # /projects/<number>/locations/<region>/services/<dashboard>
    local_user_email: str = "akramul.net@gmail.com"
    # Per-user request limits of the API (api/ratelimit.py), per instance and minute; 0 = off.
    api_rate_limit_per_minute: int = Field(default=240, ge=0)
    api_write_rate_limit_per_minute: int = Field(default=30, ge=0)
    # API data source: "auto" = Firestore/BigQuery in lab mode, built-in demo data in local
    # mode; "demo" forces demo data; "gcp" forces Firestore/BigQuery (e.g. laptop -> lab).
    api_data_source: Literal["auto", "demo", "gcp"] = "auto"

    @model_validator(mode="after")
    def _validate(self) -> "Settings":
        # Constructing the thresholds model enforces their ordering and range.
        self.severity_thresholds  # noqa: B018
        if self.app_env == "lab" and not (self.gcp_project_id and self.gcp_region):
            raise ValueError("GCP_PROJECT_ID and GCP_REGION are required when APP_ENV=lab")
        return self

    @property
    def severity_thresholds(self) -> SeverityThresholds:
        return SeverityThresholds(
            medium=self.risk_threshold_medium,
            high=self.risk_threshold_high,
            critical=self.risk_threshold_critical,
        )

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

    @property
    def remediation_can_execute(self) -> bool:
        """True only when remediation is enabled AND dry-run is explicitly switched off."""
        return self.remediation_enabled and not self.dry_run


@lru_cache
def get_settings() -> Settings:
    return Settings()
