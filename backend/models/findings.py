"""Finding and risk models (brief sections 5, 15, 17)."""

from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, Field

from models.enums import FindingStatus, Severity

Score = Annotated[float, Field(ge=0, le=100)]


class RiskComponents(BaseModel):
    """Per-dimension scores, each normalized to 0-100, before weighting."""

    privilege_severity: Score
    exposure_severity: Score
    asset_sensitivity: Score
    scope_severity: Score
    identity_risk: Score
    contextual_factor: Score


class FrameworkMapping(BaseModel):
    """A rule's mapping to an external framework. 'Mapped to', never 'compliant with'."""

    framework: str
    framework_version: str
    control_id: str
    control_title: str


class Finding(BaseModel):
    finding_id: str
    rule_id: str
    title: str
    description: str

    principal: str | None = None
    resource: str
    project: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)

    severity: Severity
    risk_score: Score  # context-aware score
    baseline_score: Score | None = None  # static rule score, kept for the research comparison
    risk_components: RiskComponents | None = None

    framework_mappings: list[FrameworkMapping] = Field(default_factory=list)
    recommended_action: str = ""
    remediation_supported: bool = False

    status: FindingStatus = FindingStatus.OPEN
    first_seen: datetime
    last_seen: datetime
    resolved_at: datetime | None = None
    remediated_at: datetime | None = None

    synthetic: bool = False  # True for generated demo/experiment data
