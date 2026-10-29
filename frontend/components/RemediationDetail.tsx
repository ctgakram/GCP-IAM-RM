import { RemediationActions } from "@/components/RemediationActions";
import { FindingLink, StatusBadge, SyntheticBadge } from "@/components/ui";
import { fmtDate } from "@/lib/format";
import type { RemediationRecord } from "@/types";

function seconds(from: string | null, to: string | null): string {
  if (!from || !to) return "—";
  return `${((new Date(to).getTime() - new Date(from).getTime()) / 1000).toFixed(1)} s`;
}

function StateBox({ title, value }: { title: string; value: unknown }) {
  return (
    <div>
      <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">{title}</p>
      <pre className="max-h-56 overflow-auto rounded-md bg-slate-900 p-2 text-xs text-slate-100">
        {value ? JSON.stringify(value, null, 2) : "—"}
      </pre>
    </div>
  );
}

/** One remediation record: policy checks, before/intended/after state, timing and audit trail. */
export function RemediationDetail({ r, isAdmin, canExecute, showFinding = true }: {
  r: RemediationRecord; isAdmin: boolean; canExecute: boolean; showFinding?: boolean;
}) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge status={r.status} />
        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">{r.action}</span>
        <span className="text-xs text-slate-500">mode {r.mode}</span>
        <SyntheticBadge show={r.synthetic} />
        {showFinding && <span className="text-xs">finding <FindingLink id={r.finding_id}>{r.finding_id}</FindingLink></span>}
      </div>
      <p className="break-all text-sm text-slate-700">{r.resource}</p>
      {r.error && <p className="rounded-md bg-slate-50 p-2 text-sm text-slate-700">{r.error}</p>}

      <RemediationActions id={r.remediation_id} status={r.status} isAdmin={isAdmin} canExecute={canExecute} />

      <div>
        <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Policy checks</p>
        <ul className="grid gap-1 text-xs sm:grid-cols-2">
          {r.policy_checks.map((c) => (
            <li key={c.check} className={c.passed ? "text-emerald-700" : "text-red-700"}>
              {c.passed ? "✓" : "✗"} <strong>{c.check}</strong> <span className="text-slate-500">{c.detail}</span>
            </li>
          ))}
        </ul>
      </div>

      <div className="grid gap-3 lg:grid-cols-3">
        <StateBox title="Original state" value={r.original_state} />
        <StateBox title="Intended change" value={r.intended_state} />
        <StateBox title="Resulting state" value={r.resulting_state} />
      </div>

      <dl className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
        {[
          ["Event → proposal", seconds(r.event_time, r.requested_at)],
          ["Proposal → dry run", seconds(r.requested_at, r.dry_run_at)],
          ["Approval → executed", seconds(r.approved_at, r.executed_at)],
          ["Executed → verified", seconds(r.executed_at, r.verified_at)],
        ].map(([k, v]) => (
          <div key={k} className="rounded-md bg-slate-50 p-2">
            <dt className="text-slate-500">{k}</dt>
            <dd className="font-semibold tabular-nums">{v}</dd>
          </div>
        ))}
      </dl>

      {r.rollback && (
        <div>
          <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Rollback ({r.rollback.type})</p>
          <pre className="overflow-auto rounded-md bg-slate-50 p-2 text-xs">{r.rollback.commands.join("\n")}</pre>
        </div>
      )}

      <div>
        <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Audit trail</p>
        <ol className="space-y-1 text-xs">
          {r.history.map((h, i) => (
            <li key={i}>
              <span className="text-slate-500">{fmtDate(h.at)}</span> · <strong>{h.step}</strong> · {h.by}
              {h.detail && <span className="text-slate-600"> — {h.detail}</span>}
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}
