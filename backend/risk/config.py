"""Load and validate backend/config/risk_model.yaml."""

from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, model_validator

from models.risk import COMPONENT_LABELS


class PrivilegeScale(BaseModel):
    roles: dict[str, float] = Field(default_factory=dict)
    admin_suffix_score: float = 75
    privileged_list_score: float = 80
    default_role_score: float = 40
    rule_defaults: dict[str, float] = Field(default_factory=dict)


class ExposureScale(BaseModel):
    allUsers: float = 100  # noqa: N815 - matches the IAM principal name
    allAuthenticatedUsers: float = 90  # noqa: N815
    external: float = 70
    internal_domain: float = 50
    internal: float = 20
    convenience: float = 10
    new_key: float = 60
    old_key_base: float = 60
    old_key_max_bonus: float = 40
    network_all_ports: float = 100
    network_forbidden_port: float = 90


class AssetScale(BaseModel):
    sensitivity: dict[str, float]
    environment_factor: dict[str, float]
    sensitive_data_floor: float = 90


class ContextualScale(BaseModel):
    base: float = 20
    external_actor: float = 40
    compound: float = 40


class RiskModelConfig(BaseModel):
    model_version: str
    weights: dict[str, float]
    baseline_scores: dict[str, float]
    privilege: PrivilegeScale
    exposure: ExposureScale
    asset: AssetScale
    scope: dict[str, float]
    identity: dict[str, float]
    contextual: ContextualScale

    @model_validator(mode="after")
    def _check(self) -> "RiskModelConfig":
        if set(self.weights) != set(COMPONENT_LABELS):
            raise ValueError(f"weights must define exactly {sorted(COMPONENT_LABELS)}")
        if any(w < 0 for w in self.weights.values()):
            raise ValueError("weights must be non-negative")
        if abs(sum(self.weights.values()) - 1.0) > 1e-6:
            raise ValueError(f"weights must sum to 1, got {sum(self.weights.values())}")
        if set(self.baseline_scores) != {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError("baseline_scores must define LOW, MEDIUM, HIGH, CRITICAL")
        return self

    def with_weights(
        self, weights: dict[str, float], version_suffix: str = ""
    ) -> "RiskModelConfig":
        """Copy with different weights (normalised to sum 1), for sensitivity analysis."""
        total = sum(weights.values())
        normalised = {k: v / total for k, v in weights.items()}
        data = self.model_dump()
        data.update(weights=normalised, model_version=self.model_version + version_suffix)
        return RiskModelConfig.model_validate(data)


@lru_cache
def load_risk_model(config_dir: str) -> RiskModelConfig:
    with (Path(config_dir) / "risk_model.yaml").open(encoding="utf-8") as fh:
        return RiskModelConfig.model_validate(yaml.safe_load(fh))
