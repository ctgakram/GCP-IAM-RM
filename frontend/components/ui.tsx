import Link from "next/link";
import type { ReactNode } from "react";

import { STATUS_STYLES } from "@/lib/navigation";
import { SEVERITY_STYLES } from "@/lib/severity";
import type { Severity } from "@/types";

export function Badge({ className, children }: { className: string; children: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset whitespace-nowrap ${className}`}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity | null | undefined }) {
  if (!severity) return <span className="text-slate-400">—</span>;
  return <Badge className={SEVERITY_STYLES[severity]}>{severity}</Badge>;
}

export function StatusBadge({ status }: { status: string }) {
  return <Badge className={STATUS_STYLES[status] ?? STATUS_STYLES.SUPPRESSED}>{status.replace("_", " ")}</Badge>;
}

export function SyntheticBadge({ show }: { show: boolean }) {
  return show ? <Badge className="bg-violet-50 text-violet-700 ring-violet-600/20">SYNTHETIC</Badge> : null;
}

export function Card({ title, action, children, className = "" }: {
  title?: string; action?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={`rounded-lg border border-slate-200 bg-white ${className}`}>
      {title && (
        <header className="flex items-center justify-between border-b border-slate-100 px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-800">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Stat({ label, value, hint, tone = "text-slate-900" }: {
  label: string; value: ReactNode; hint?: string; tone?: string;
}) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <p className="text-xs font-medium text-slate-500">{label}</p>
      <p className={`mt-1 text-2xl font-semibold ${tone}`}>{value}</p>
      {hint && <p className="mt-0.5 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

/** Context-aware score with its baseline underneath (the research comparison, always visible). */
export function ScoreCell({ score, baseline }: { score: number; baseline: number | null }) {
  return (
    <div className="leading-tight">
      <div className="flex items-center gap-2">
        <div className="h-1.5 w-14 rounded bg-slate-100">
          <div className="h-1.5 rounded bg-slate-800" style={{ width: `${Math.min(100, score)}%` }} />
        </div>
        <span className="font-semibold tabular-nums">{score.toFixed(1)}</span>
      </div>
      {baseline !== null && <span className="text-xs text-slate-400 tabular-nums">baseline {baseline.toFixed(0)}</span>}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-sm text-slate-400">{children}</p>;
}

export function ErrorBox({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  return (
    <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800">
      <p className="font-medium">Could not load data from the API.</p>
      <p className="mt-1 font-mono text-xs">{message}</p>
      <p className="mt-2 text-xs">Is the API running? Locally: <code>uvicorn api.main:app --port 8000</code> with AUTH_MODE=local.</p>
    </div>
  );
}

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="min-w-full text-left text-sm">
        <thead>
          <tr className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500">
            {head.map((h) => (
              <th key={h} className="px-3 py-2 font-medium">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">{children}</tbody>
      </table>
    </div>
  );
}

export function Td({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <td className={`px-3 py-2 align-top ${className}`}>{children}</td>;
}

export function FindingLink({ id, children }: { id: string; children: ReactNode }) {
  return (
    <Link href={`/findings/${id}`} className="font-medium text-slate-900 hover:underline">
      {children}
    </Link>
  );
}
