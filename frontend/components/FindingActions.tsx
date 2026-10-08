"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

const ACTIONS: Record<string, { label: string; target: string }[]> = {
  OPEN: [{ label: "Acknowledge", target: "ACKNOWLEDGED" }, { label: "Suppress", target: "SUPPRESSED" }],
  REOPENED: [{ label: "Acknowledge", target: "ACKNOWLEDGED" }, { label: "Suppress", target: "SUPPRESSED" }],
  ACKNOWLEDGED: [{ label: "Mark remediation pending", target: "REMEDIATION_PENDING" }, { label: "Suppress", target: "SUPPRESSED" }, { label: "Back to open", target: "OPEN" }],
  REMEDIATION_PENDING: [{ label: "Back to acknowledged", target: "ACKNOWLEDGED" }],
  SUPPRESSED: [{ label: "Unsuppress", target: "OPEN" }],
};

/** Admin-only lifecycle buttons; the API enforces the role and the allowed transitions. */
export function FindingActions({ id, status, isAdmin }: { id: string; status: string; isAdmin: boolean }) {
  const router = useRouter();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const actions = ACTIONS[status] ?? [];

  if (!isAdmin) return <p className="text-xs text-slate-400">Read-only access: status changes need the admin role.</p>;
  if (!actions.length) return <p className="text-xs text-slate-400">No manual actions in status {status}; the system manages this state.</p>;

  async function apply(target: string) {
    setBusy(true);
    setError(null);
    const res = await fetch(`/api/findings/${id}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: target, note }),
    });
    setBusy(false);
    if (!res.ok) {
      setError((await res.json().catch(() => ({}))).detail ?? `failed (${res.status})`);
      return;
    }
    setNote("");
    router.refresh();
  }

  return (
    <div className="space-y-2">
      <input
        value={note}
        onChange={(e) => setNote(e.target.value)}
        maxLength={500}
        placeholder="Note (optional, recorded in the history)"
        className="w-full rounded-md border border-slate-300 px-3 py-1.5 text-sm"
      />
      <div className="flex flex-wrap gap-2">
        {actions.map((a) => (
          <button
            key={a.target}
            disabled={busy}
            onClick={() => apply(a.target)}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
          >
            {a.label}
          </button>
        ))}
      </div>
      {error && <p className="text-xs text-red-700">{error}</p>}
    </div>
  );
}
