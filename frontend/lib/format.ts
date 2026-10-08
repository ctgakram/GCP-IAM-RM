export function fmtDate(value: string | null | undefined): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function fmtScore(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : value.toFixed(1);
}

export function fmtMs(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  return value >= 1000 ? `${(value / 1000).toFixed(1)} s` : `${Math.round(value)} ms`;
}

export function fmtPct(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : `${(value * 100).toFixed(1)}%`;
}

/** Shorten long GCP resource names for tables, keeping the distinctive tail. */
export function shortResource(name: string): string {
  return name
    .replace(/^projects\/_\/buckets\//, "bucket: ")
    .replace(/^projects\/([^/]+)\/global\/firewalls\//, "firewall: ")
    .replace(/^projects\/-\/serviceAccounts\//, "SA: ")
    .replace(/^projects\/([^/]+)\/serviceAccounts\//, "SA: ")
    .replace(/^projects\//, "project: ");
}

export function shortMember(member: string | null | undefined): string {
  if (!member) return "—";
  return member.replace(/^serviceAccount:/, "SA ").replace(/^user:/, "").replace(/^group:/, "group ");
}

export const COMPONENT_LABELS: Record<string, string> = {
  privilege_severity: "Privilege",
  exposure_severity: "Exposure",
  asset_sensitivity: "Asset sensitivity",
  scope_severity: "Scope",
  identity_risk: "Identity",
  contextual_factor: "Context",
};
