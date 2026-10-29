export const NAV_ITEMS = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/findings", label: "Findings" },
  { href: "/identities", label: "Identities" },
  { href: "/resources", label: "Resources" },
  { href: "/events", label: "Events" },
  { href: "/remediations", label: "Remediations" },
  { href: "/rules", label: "Rules" },
  { href: "/analytics", label: "Analytics" },
  { href: "/settings", label: "Settings" },
] as const;

export const STATUS_STYLES: Record<string, string> = {
  OPEN: "bg-red-50 text-red-700 ring-red-600/20",
  REOPENED: "bg-red-50 text-red-700 ring-red-600/20",
  ACKNOWLEDGED: "bg-amber-50 text-amber-800 ring-amber-600/20",
  REMEDIATION_PENDING: "bg-blue-50 text-blue-700 ring-blue-600/20",
  REMEDIATED: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  RESOLVED: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  SUPPRESSED: "bg-slate-100 text-slate-600 ring-slate-500/20",
  // remediation records
  PROPOSED: "bg-blue-50 text-blue-700 ring-blue-600/20",
  DRY_RUNNING: "bg-blue-50 text-blue-700 ring-blue-600/20",
  AWAITING_APPROVAL: "bg-amber-50 text-amber-800 ring-amber-600/20",
  APPROVED: "bg-blue-50 text-blue-700 ring-blue-600/20",
  EXECUTING: "bg-blue-50 text-blue-700 ring-blue-600/20",
  VERIFIED: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  NOT_NEEDED: "bg-slate-100 text-slate-600 ring-slate-500/20",
  REJECTED: "bg-slate-100 text-slate-600 ring-slate-500/20",
  BLOCKED: "bg-slate-100 text-slate-700 ring-slate-500/30",
  FAILED: "bg-red-50 text-red-700 ring-red-600/20",
};
