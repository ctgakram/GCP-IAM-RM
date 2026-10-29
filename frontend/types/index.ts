// API response shapes (backend/api/main.py, backend/api/views.py).

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type FindingStatus =
  | "OPEN"
  | "ACKNOWLEDGED"
  | "REMEDIATION_PENDING"
  | "REMEDIATED"
  | "SUPPRESSED"
  | "RESOLVED"
  | "REOPENED";

export interface Me {
  email: string;
  role: "admin" | "viewer";
  data_source: "demo" | "gcp";
  remediation_enabled: boolean;
  dry_run: boolean;
}

export interface FindingSummary {
  finding_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  risk_score: number;
  baseline_score: number | null;
  baseline_severity: Severity | null;
  status: FindingStatus;
  principal: string | null;
  resource: string;
  project: string | null;
  environment: string | null;
  sensitivity: string | null;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  occurrence_count: number;
  detection_source: string | null;
  synthetic: boolean;
}

export interface ComponentScore {
  value: number;
  weight: number;
  contribution: number;
  reason: string;
}

export interface FrameworkMapping {
  framework: string;
  framework_version: string;
  control_id: string;
  control_title: string;
}

export interface StatusChange {
  status: FindingStatus;
  at: string;
  by: string;
  note: string;
}

export interface FindingDetail extends Omit<FindingSummary, "baseline_severity"> {
  description: string;
  evidence: Record<string, unknown>;
  baseline_severity: Severity | null;
  risk: {
    model_version: string;
    risk_score: number;
    severity: Severity;
    components: Record<string, ComponentScore>;
    primary_contributors: string[];
    baseline_score: number;
    baseline_severity: Severity;
  } | null;
  framework_mappings: FrameworkMapping[];
  recommended_action: string;
  remediation_supported: boolean;
  status_history: StatusChange[];
  match_key: string;
  last_event_id: string | null;
  alerts: AlertRecord[];
  remediations: RemediationRecord[];
}

export type RemediationStatus =
  | "PROPOSED"
  | "DRY_RUNNING"
  | "AWAITING_APPROVAL"
  | "NOT_NEEDED"
  | "REJECTED"
  | "APPROVED"
  | "EXECUTING"
  | "VERIFIED"
  | "BLOCKED"
  | "FAILED";

export interface RemediationRecord {
  remediation_id: string;
  finding_id: string;
  rule_id: string;
  action: string;
  resource: string;
  target: Record<string, unknown>;
  status: RemediationStatus;
  mode: "DRY_RUN" | "EXECUTE";
  policy_checks: { check: string; passed: boolean; detail: string }[];
  initiated_by: string;
  approved_by: string | null;
  approval_note: string;
  original_state: Record<string, unknown> | null;
  intended_state: Record<string, unknown> | null;
  resulting_state: Record<string, unknown> | null;
  success: boolean | null;
  error: string | null;
  rollback: { type: string; commands: string[] } | null;
  event_time: string | null;
  detected_at: string | null;
  requested_at: string;
  dry_run_at: string | null;
  approved_at: string | null;
  executed_at: string | null;
  verified_at: string | null;
  history: { at: string; step: string; by: string; detail: string }[];
  synthetic: boolean;
}

export interface AlertRecord {
  alert_id: string;
  finding_id: string;
  channel: string;
  status: "SENT" | "LOGGED" | "QUEUED" | "SUPPRESSED" | "FAILED";
  reason: string;
  severity: string;
  event_id: string;
  created_at: string;
  sent_at: string | null;
  synthetic: boolean;
}

export interface IdentityRow {
  identity: string;
  kind: string;
  risk_score: number;
  open_findings: number;
  total_findings: number;
  highest_severity: Severity | null;
  privileged_roles: string[];
  resources: string[];
  last_seen: string;
  synthetic: boolean;
}

export interface ResourceRow {
  resource: string;
  kind: string | null;
  environment: string | null;
  sensitivity: string | null;
  public_access_prevention_enforced: boolean | null;
  risk_score: number;
  open_findings: number;
  total_findings: number;
  highest_severity: Severity | null;
  rules: string[];
  synthetic: boolean;
}

export interface Summary {
  total_findings: number;
  open_findings: number;
  resolved_findings: number;
  by_severity: Record<Severity, number>;
  by_status: Record<string, number>;
  by_rule: Record<string, number>;
  exposure: Record<string, number>;
  average_open_risk: number | null;
  average_open_baseline: number | null;
  top_identities: IdentityRow[];
  top_resources: ResourceRow[];
}

export interface TrendPoint {
  date: string;
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  avg_context: number | null;
  avg_baseline: number | null;
}

export interface EventRow {
  event_id: string;
  source: string;
  event_time: string;
  receive_time: string;
  processed_at: string | null;
  service_name?: string;
  method_name: string;
  principal_email: string | null;
  resource_name: string;
  change_type?: string;
  matched_rules: string[] | null;
}

export interface Rule {
  rule_id: string;
  name: string;
  static_severity: Severity;
  equivalent_scc_detector: string | null;
  remediation_guidance: string;
  framework_mappings: FrameworkMapping[];
  open_findings: number;
}

export interface LatencyStats {
  n: number;
  min: number | null;
  max: number | null;
  mean: number | null;
  median: number | null;
  p95: number | null;
}

export type Latency = Record<string, Record<string, LatencyStats>>;

export interface Accuracy {
  events_evaluated: number;
  events_fully_correct: number;
  tp: number;
  fp: number;
  fn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  by_rule: { rule_id: string; tp: number; fp: number; fn: number; precision: number | null; recall: number | null; f1: number | null }[];
}

export interface PlatformSettings {
  risk_model: { version: string; weights: Record<string, number>; baseline_scores: Record<string, number> };
  severity_thresholds: { medium: number; high: number; critical: number };
  service_account_key_max_age_days: number;
  internal_identities: { internal_emails: string[]; internal_domains: string[]; internal_service_account_patterns: string[] };
  asset_defaults: Record<string, string>;
  network_policy: { internet_ranges: string[]; forbidden_ports: number[] };
  remediation: {
    enabled: boolean;
    dry_run: boolean;
    policy: {
      require_approval: boolean;
      require_score_at_least: number;
      allowed_environments: string[];
      allow_synthetic: boolean;
      actions: Record<string, { action: string; allowed_resource_patterns: string[]; required_label: { key: string; value: string } | null }>;
    };
  };
  data_source: string;
}
