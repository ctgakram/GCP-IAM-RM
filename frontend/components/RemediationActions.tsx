"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

/** Admin-only approve/reject. The API re-checks the policy; the remediation service checks it again. */
export function RemediationActions({ id, status, isAdmin, canExecute }: {
  id: string; status: string; isAdmin: boolean; canExecute: boolean;
}) {
  const router = useRouter();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (status !== "AWAITING_APPROVAL") return null;
  if (!isAdmin) return <p className="text-xs text-slate-400">Waiting for an admin to approve or reject.</p>;

  async function decide(kind: "approve" | "reject") {
    if (kind === "approve" && canExecute &&
        !window.confirm("Execution is ENABLED. Approving will change the live resource now. Continue?")) {
      return;
    }
    setBusy(true);
    setError(null);
    const res = await fetch(`/api/remediations/${id}/${kind}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ note }),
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
        placeholder="Approval note (recorded in the audit trail)"
        className="w-full rounded-md border border-slate-300 px-3 py-1.5 text-sm"
      />
      <div className="flex flex-wrap gap-2">
        <button
          disabled={busy}
          onClick={() => decide("approve")}
          className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-700 disabled:opacity-50"
        >
          {canExecute ? "Approve and execute" : "Approve (dry-run mode: will be recorded as BLOCKED)"}
        </button>
        <button
          disabled={busy}
          onClick={() => decide("reject")}
          className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
        >
          Reject
        </button>
      </div>
      {error && <p className="text-xs text-red-700">{error}</p>}
    </div>
  );
}
