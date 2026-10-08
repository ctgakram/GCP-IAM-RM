"""Resource context gathered by the Context Enricher (brief section 6).

Populated from GCP labels/metadata, Cloud Asset Inventory and the project's own
asset-classification configuration. Rules and the risk engine read it; they never
call GCP APIs themselves.
"""

from typing import Literal

from pydantic import BaseModel, Field

Environment = Literal["production", "staging", "development", "lab", "unknown"]
Sensitivity = Literal["critical", "high", "medium", "low", "unknown"]


class ResourceContext(BaseModel):
    resource_name: str
    resource_kind: str = "unknown"  # gcs_bucket, project, service_account, gce_firewall_rule...
    short_name: str = ""
    environment: Environment = "unknown"
    sensitivity: Sensitivity = "unknown"
    data_classification: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)

    # Effective-exposure controls (e.g. bucket public access prevention). None = not known.
    public_access_prevention_enforced: bool | None = None
    # Public principals currently bound on the resource (live lookup), for state-based checks.
    current_public_members: list[str] = Field(default_factory=list)

    # Where each value came from (defaults, classification_rule[i], label:x, live:storage).
    sources: list[str] = Field(default_factory=list)
