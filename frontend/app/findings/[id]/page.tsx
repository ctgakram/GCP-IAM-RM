import Link from "next/link";

import { FindingActions } from "@/components/FindingActions";
import { RemediationDetail } from "@/components/RemediationDetail";
import { Card, ErrorBox, SeverityBadge, StatusBadge, SyntheticBadge, Table, Td } from "@/components/ui";
import { COMPONENT_LABELS, fmtDate, fmtScore } from "@/lib/format";
import { ApiError, apiGet } from "@/lib/server-api";
import type { FindingDetail, Me } from "@/types";

type Props = { params: Promise<{ id: string }> };

export default async function FindingDetailPage({ params }: Props) {
  const { id } = await params;
  let f: FindingDetail, me: Me;
  try {
    [f, me] = await Promise.all([apiGet<FindingDetail>(`/api/findings/${encodeURIComponent(id)}`), apiGet<Me>("/api/me")]);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) {
      return <p className="text-sm text-slate-600">Finding not found. <Link href="/findings" className="underline">Back to findings</Link></p>;
    }
    return <ErrorBox error={e} />;
  }
  const components = f.risk ? Object.entries(f.risk.components) : [];
  const maxContribution = Math.max(1, ...components.map(([, c]) => c.contribution));

  return (
    <>
      <Link href="/findings" className="text-xs text-slate-500 hover:underline">← Findings</Link>
      <header className="mt-2 mb-6 flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <SeverityBadge severity={f.severity} /> <StatusBadge status={f.status} /> <SyntheticBadge show={f.synthetic} />
          </div>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight">{f.title}</h1>
          <p className="mt-1 max-w-3xl text-sm text-slate-600">{f.description}</p>
        </div>
        <div className="flex gap-3">
          <div className="rounded-lg border border-slate-200 bg-white px-5 py-3 text-center">
            <p className="text-xs text-slate-500">Risk score</p>
            <p className="text-3xl font-semibold tabular-nums">{fmtScore(f.risk_score)}<span className="text-base text-slate-400">/100</span></p>
            <p className="text-xs text-slate-500">context-aware</p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-5 py-3 text-center">
            <p className="text-xs text-slate-500">Baseline</p>
            <p className="text-3xl font-semibold tabular-nums text-slate-500">{fmtScore(f.baseline_score)}</p>
            <p className="text-xs text-slate-500">static: {f.baseline_severity ?? "—"}</p>
          </div>
        </div>
      </header>

      <div className="grid gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card title="Why this score?" action={f.risk && <span className="text-xs text-slate-400">model {f.risk.model_version}</span>}>
            {!f.risk ? <p className="text-sm text-slate-500">No explanation stored.</p> : (
              <>
                <div className="space-y-3">
                  {components.map(([name, c]) => (
                    <div key={name}>
                      <div className="flex items-baseline justify-between text-sm">
                        <span className="font-medium">{COMPONENT_LABELS[name] ?? name}</span>
                        <span className="tabular-nums text-slate-600">
                          {c.value} × {c.weight} = <strong className="text-slate-900">{c.contribution.toFixed(1)}</strong> pts
                        </span>
                      </div>
                      <div className="mt-1 h-2 rounded bg-slate-100">
                        <div className="h-2 rounded bg-slate-800" style={{ width: `${(c.contribution / maxContribution) * 100}%` }} />
                      </div>
                      <p className="mt-0.5 text-xs text-slate-500">{c.reason}</p>
                    </div>
                  ))}
                </div>
                <div className="mt-4 rounded-md bg-slate-50 p-3">
                  <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Primary contributors</p>
                  <ol className="mt-1 list-decimal pl-5 text-sm text-slate-700">
                    {f.risk.primary_contributors.map((c) => <li key={c}>{c}</li>)}
                  </ol>
                </div>
              </>
            )}
          </Card>

          <Card title="Event timeline">
            <ol className="relative ml-2 border-l border-slate-200">
              {f.status_history.map((h, i) => (
                <li key={i} className="mb-4 ml-4">
                  <span className="absolute -left-1.5 mt-1.5 h-3 w-3 rounded-full border border-white bg-slate-400" />
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge status={h.status} />
                    <span className="text-xs text-slate-500">{fmtDate(h.at)}</span>
                  </div>
                  <p className="mt-0.5 text-sm text-slate-700">{h.note || "—"}</p>
                  <p className="text-xs text-slate-400">by {h.by}</p>
                </li>
              ))}
            </ol>
            <p className="text-xs text-slate-400">
              Detected via {f.detection_source ?? "?"} · observed {f.occurrence_count}× · last event {f.last_event_id ?? "—"}
            </p>
          </Card>

          <Card title="Alerts">
            {f.alerts.length === 0 ? (
              <p className="text-sm text-slate-500">No alerts for this finding (LOW severity, synthetic, or not yet alerted).</p>
            ) : (
              <Table head={["Time", "Channel", "Outcome", "Reason"]}>
                {f.alerts.map((a, i) => (
                  <tr key={i}>
                    <Td className="whitespace-nowrap text-xs text-slate-500">{fmtDate(a.sent_at ?? a.created_at)}</Td>
                    <Td className="text-xs">{a.channel}</Td>
                    <Td className="text-xs font-medium">{a.status}</Td>
                    <Td className="text-xs text-slate-500">{a.reason || "—"}</Td>
                  </tr>
                ))}
              </Table>
            )}
            <p className="mt-2 text-xs text-slate-400">
              LOGGED = recorded on the log channel (no Slack/email configured). QUEUED = waiting for the daily digest.
            </p>
          </Card>

          {f.remediations.length > 0 && (
            <Card title="Remediation">
              <div className="space-y-6">
                {f.remediations.map((r) => (
                  <RemediationDetail key={r.remediation_id} r={r} showFinding={false}
                    isAdmin={me.role === "admin"} canExecute={me.remediation_enabled && !me.dry_run} />
                ))}
              </div>
            </Card>
          )}

          <Card title="Evidence">
            <pre className="max-h-96 overflow-auto rounded-md bg-slate-900 p-3 text-xs text-slate-100">{JSON.stringify(f.evidence, null, 2)}</pre>
          </Card>
        </div>

        <div className="space-y-6">
          <Card title="Details">
            <dl className="space-y-2 text-sm">
              {[
                ["Rule", <Link key="r" href="/rules" className="hover:underline">{f.rule_id}</Link>],
                ["Affected identity", f.principal ?? "—"],
                ["Affected resource", f.resource],
                ["Project", f.project ?? "—"],
                ["Environment", f.environment ?? "—"],
                ["Asset sensitivity", f.sensitivity ?? "—"],
                ["Detected", fmtDate(f.first_seen)],
                ["Last seen", fmtDate(f.last_seen)],
                ["Resolved", fmtDate(f.resolved_at)],
              ].map(([k, v], i) => (
                <div key={i}>
                  <dt className="text-xs text-slate-500">{k}</dt>
                  <dd className="break-all">{v}</dd>
                </div>
              ))}
            </dl>
          </Card>

          <Card title="Recommended remediation">
            <p className="text-sm text-slate-700">{f.recommended_action || "—"}</p>
            <p className="mt-3 text-xs text-slate-500">
              Controlled remediation:{" "}
              {f.remediations.length > 0
                ? `${f.remediations.length} record(s), latest ${f.remediations[0].status} (details below)`
                : f.remediation_supported
                  ? "not proposed (the rule, resource, score or environment is not allowlisted by the remediation policy)"
                  : "not supported for this rule"}
              .
            </p>
          </Card>

          <Card title="Lifecycle">
            <FindingActions id={f.finding_id} status={f.status} isAdmin={me.role === "admin"} />
          </Card>

          <Card title="Framework mappings">
            <p className="mb-2 text-xs text-slate-500">Mapped to (not a compliance claim)</p>
            <Table head={["Framework", "Control"]}>
              {f.framework_mappings.map((m, i) => (
                <tr key={i}>
                  <Td className="text-xs">{m.framework}<br /><span className="text-slate-400">{m.framework_version}</span></Td>
                  <Td className="text-xs"><strong>{m.control_id}</strong> {m.control_title}</Td>
                </tr>
              ))}
            </Table>
          </Card>
        </div>
      </div>
    </>
  );
}
