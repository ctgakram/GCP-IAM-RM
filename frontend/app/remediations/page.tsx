import { PageHeader } from "@/components/PageHeader";
import { RemediationDetail } from "@/components/RemediationDetail";
import { Card, Empty, ErrorBox } from "@/components/ui";
import { apiGet } from "@/lib/server-api";
import type { Me, RemediationRecord } from "@/types";

export default async function RemediationsPage() {
  let me: Me, records: RemediationRecord[];
  try {
    [me, records] = await Promise.all([
      apiGet<Me>("/api/me"),
      apiGet<RemediationRecord[]>("/api/remediations"),
    ]);
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  const canExecute = me.remediation_enabled && !me.dry_run;
  const waiting = records.filter((r) => r.status === "AWAITING_APPROVAL").length;
  return (
    <>
      <PageHeader
        title="Remediations"
        description="Policy-controlled remediation: allowlist → risk threshold → dry run → admin approval → predefined action → verification."
      />
      <div className="mb-6 grid gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Execution</p>
          <p className={`text-lg font-semibold ${canExecute ? "text-red-700" : "text-emerald-700"}`}>
            {canExecute ? "ENABLED (approved actions change resources)" : "Off: dry-run only"}
          </p>
          <p className="text-xs text-slate-400">REMEDIATION_ENABLED={String(me.remediation_enabled)} · DRY_RUN={String(me.dry_run)}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Awaiting approval</p>
          <p className="text-lg font-semibold">{waiting}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs text-slate-500">Records</p>
          <p className="text-lg font-semibold">{records.length}</p>
        </div>
      </div>
      {records.length === 0 ? (
        <Card title="Remediation records">
          <Empty>
            No remediation records. A record is proposed only for an allowlisted rule on an allowlisted
            test resource with a high enough risk score (see Settings → Remediation policy).
          </Empty>
        </Card>
      ) : (
        <div className="space-y-4">
          {records.map((r) => (
            <Card key={r.remediation_id} title={r.remediation_id} action={<span className="text-xs text-slate-400">{r.rule_id}</span>}>
              <RemediationDetail r={r} isAdmin={me.role === "admin"} canExecute={canExecute} />
            </Card>
          ))}
        </div>
      )}
    </>
  );
}
