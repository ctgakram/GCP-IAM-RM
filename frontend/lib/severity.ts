import type { Severity } from "../types";

export interface SeverityThresholds {
  medium: number;
  high: number;
  critical: number;
}

export const DEFAULT_THRESHOLDS: SeverityThresholds = { medium: 25, high: 50, critical: 75 };

// Display helper only -- the authoritative severity always comes from the backend.
export function classifySeverity(
  score: number,
  thresholds: SeverityThresholds = DEFAULT_THRESHOLDS,
): Severity {
  if (!Number.isFinite(score) || score < 0 || score > 100) {
    throw new RangeError(`risk score must be within 0-100, got ${score}`);
  }
  if (score >= thresholds.critical) return "CRITICAL";
  if (score >= thresholds.high) return "HIGH";
  if (score >= thresholds.medium) return "MEDIUM";
  return "LOW";
}

export const SEVERITY_STYLES: Record<Severity, string> = {
  CRITICAL: "bg-red-100 text-red-800 ring-red-600/20",
  HIGH: "bg-orange-100 text-orange-800 ring-orange-600/20",
  MEDIUM: "bg-amber-100 text-amber-800 ring-amber-600/20",
  LOW: "bg-slate-100 text-slate-700 ring-slate-500/20",
};
