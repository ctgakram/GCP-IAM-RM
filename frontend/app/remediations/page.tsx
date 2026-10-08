import { PageHeader } from "@/components/PageHeader";
import { Card, Empty, ErrorBox } from "@/components/ui";
import { apiGet } from "@/lib/server-api";
import type { Me } from "@/types";

export default async function RemediationsPage() {
  let me: Me, records: unknown[];
  try {
    [me, records] = await Promise.all([apiGet<Me>("/api/me"), apiGet<unknown[]>("/api/remediations")]);
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  return (
    <>
      <PageHeader title="Remediations" description="Policy-controlled remediation actions with before/after state and audit trail." />
      <div className="mb-6 grid gap-3 sm:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Automated remediation</p>
          <p className={`text-lg font-semibold ${me.remediation_enabled ? "text-red-700" : "text-emerald-700"}`}>
            {me.remediation_enabled ? "ENABLED" : "Disabled"}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Mode</p>
          <p className="text-lg font-semibold">{me.dry_run ? "Dry-run (no changes are made)" : "Execute"}</p>
        </div>
      </div>
      <Card title="Remediation records">
        {records.length === 0 && (
          <Empty>
            No remediation records yet. The policy engine (allowlist → risk threshold → environment → approval → predefined
            action → verification) is implemented in Phase 9.
          </Empty>
        )}
      </Card>
    </>
  );
}
