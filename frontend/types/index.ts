// Mirrors backend/models. Kept in sync manually until the API is generated from OpenAPI (Phase 7).

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type FindingStatus =
  | "OPEN"
  | "ACKNOWLEDGED"
  | "REMEDIATION_PENDING"
  | "REMEDIATED"
  | "SUPPRESSED"
  | "RESOLVED"
  | "REOPENED";

export interface RiskComponents {
  privilege_severity: number;
  exposure_severity: number;
  asset_sensitivity: number;
  scope_severity: number;
  identity_risk: number;
  contextual_factor: number;
}

export interface FrameworkMapping {
  framework: string;
  framework_version: string;
  control_id: string;
  control_title: string;
}

export interface Finding {
  finding_id: string;
  rule_id: string;
  title: string;
  description: string;
  principal: string | null;
  resource: string;
  project: string | null;
  evidence: Record<string, unknown>;
  severity: Severity;
  risk_score: number;
  baseline_score: number | null;
  risk_components: RiskComponents | null;
  framework_mappings: FrameworkMapping[];
  recommended_action: string;
  remediation_supported: boolean;
  status: FindingStatus;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  remediated_at: string | null;
  synthetic: boolean;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  remediation_enabled: boolean;
  dry_run: boolean;
}
