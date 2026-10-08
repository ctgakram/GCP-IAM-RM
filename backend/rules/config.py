"""Load and validate the data-driven YAML configuration in backend/config/."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from models.findings import FrameworkMapping


class RoleConfig(BaseModel):
    owner: str = "roles/owner"
    editor: str = "roles/editor"
    privileged: list[str] = Field(default_factory=list)
    privileged_suffixes: list[str] = Field(default_factory=list)
    broad_scope: list[str] = Field(default_factory=list)

    def is_privileged(self, role: str) -> bool:
        return role in self.privileged or role.endswith(tuple(self.privileged_suffixes))


class KeyConfig(BaseModel):
    expected_key_service_accounts: list[str] = Field(default_factory=list)


class StorageConfig(BaseModel):
    public_members: list[str] = Field(default_factory=lambda: ["allUsers", "allAuthenticatedUsers"])
    sensitive_levels: list[str] = Field(default_factory=lambda: ["high", "critical"])
    sensitive_data_classifications: list[str] = Field(default_factory=list)


class NetworkConfig(BaseModel):
    internet_ranges: list[str] = Field(default_factory=lambda: ["0.0.0.0/0", "::/0"])
    forbidden_ports: list[int] = Field(default_factory=lambda: [22, 3389])


class SecurityRulesConfig(BaseModel):
    roles: RoleConfig = Field(default_factory=RoleConfig)
    service_account_keys: KeyConfig = Field(default_factory=KeyConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)


class IdentityConfig(BaseModel):
    internal_emails: list[str] = Field(default_factory=list)
    internal_domains: list[str] = Field(default_factory=list)
    internal_service_account_patterns: list[str] = Field(default_factory=list)


class ClassificationRule(BaseModel):
    resource_types: list[str] | None = None
    name_patterns: list[str] | None = None
    environment: str | None = None
    sensitivity: str | None = None
    data_classification: str | None = None


class AssetClassificationConfig(BaseModel):
    defaults: dict[str, str] = Field(default_factory=dict)
    label_keys: dict[str, str] = Field(default_factory=dict)
    rules: list[ClassificationRule] = Field(default_factory=list)


class MappingEntry(BaseModel):
    framework: str
    control_id: str
    control_title: str | None = None


class RuleMetadata(BaseModel):
    name: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    scc_detector: str | None = None
    mappings: list[MappingEntry] = Field(default_factory=list)
    remediation_guidance: str = ""


class FrameworkMappingsConfig(BaseModel):
    frameworks: dict[str, dict[str, str]]
    csf_titles: dict[str, str] = Field(default_factory=dict)
    rules: dict[str, RuleMetadata]

    def mappings_for(self, rule_id: str) -> list[FrameworkMapping]:
        meta = self.rules.get(rule_id)
        if meta is None:
            return []
        result = []
        for m in meta.mappings:
            fw = self.frameworks[m.framework]
            title = m.control_title or self.csf_titles.get(m.control_id, "")
            result.append(
                FrameworkMapping(
                    framework=fw["framework"],
                    framework_version=fw["framework_version"],
                    control_id=m.control_id,
                    control_title=title,
                )
            )
        return result


class PlatformConfig(BaseModel):
    rules: SecurityRulesConfig
    identities: IdentityConfig
    assets: AssetClassificationConfig
    mappings: FrameworkMappingsConfig


def _load(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


@lru_cache
def load_platform_config(config_dir: str) -> PlatformConfig:
    base = Path(config_dir)
    return PlatformConfig(
        rules=SecurityRulesConfig.model_validate(_load(base / "security_rules.yaml")),
        identities=IdentityConfig.model_validate(_load(base / "identities.yaml")),
        assets=AssetClassificationConfig.model_validate(_load(base / "asset_classification.yaml")),
        mappings=FrameworkMappingsConfig.model_validate(_load(base / "framework_mappings.yaml")),
    )
