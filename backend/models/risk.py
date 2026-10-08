"""Risk assessment produced by the risk engine (brief sections 5 and 16)."""

from typing import Literal

from pydantic import BaseModel, Field

from models.enums import Severity

ComponentName = Literal[
    "privilege_severity",
    "exposure_severity",
    "asset_sensitivity",
    "scope_severity",
    "identity_risk",
    "contextual_factor",
]

COMPONENT_LABELS: dict[str, str] = {
    "privilege_severity": "Privilege severity",
    "exposure_severity": "Exposure",
    "asset_sensitivity": "Asset sensitivity",
    "scope_severity": "Scope",
    "identity_risk": "Identity risk",
    "contextual_factor": "Context",
}


class ComponentScore(BaseModel):
    value: float = Field(ge=0, le=100)
    weight: float = Field(ge=0, le=1)
    contribution: float  # value × weight, i.e. points of the final score
    reason: str


class RiskAssessment(BaseModel):
    model_version: str
    # Context-aware model
    risk_score: float = Field(ge=0, le=100)
    severity: Severity
    components: dict[ComponentName, ComponentScore]
    primary_contributors: list[str]
    # Baseline (static rule severity) model, for the research comparison
    baseline_score: float = Field(ge=0, le=100)
    baseline_severity: Severity
