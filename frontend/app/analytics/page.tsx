import { ScoreComparisonChart } from "@/components/charts";
import { PageHeader } from "@/components/PageHeader";
import { Card, Empty, ErrorBox, Table, Td } from "@/components/ui";
import { fmtMs, fmtPct, fmtScore } from "@/lib/format";
import { apiGet } from "@/lib/server-api";
import type { Accuracy, FindingSummary, Latency } from "@/types";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const SOURCE_LABELS: Record<string, string> = {
  AUDIT_LOG: "Real audit-log events",
  ASSET_INVENTORY: "Inventory snapshots",
  SYNTHETIC: "Synthetic (published straight to Pub/Sub)",
  ALERTS: "Alerts on real findings",
  ALERTS_SYNTHETIC: "Alerts on synthetic findings",
};

const MEASURE_LABELS: Record<string, string> = {
  ingestion: "event → ingestion",
  end_to_end: "event → analyzer done",
  event_to_alert: "event → alert sent",
};

export default async function AnalyticsPage({ searchParams }: Props) {
  const sp = await searchParams;
  const since = typeof sp.since === "string" && sp.since ? sp.since : "";
  const days = typeof sp.days === "string" ? sp.days : "7";
  let latency: Latency, accuracy: Accuracy, findings: FindingSummary[];
  try {
    const sinceQ = since ? `&since=${encodeURIComponent(since)}` : "";
    [latency, accuracy, findings] = await Promise.all([
      apiGet<Latency>(`/api/analytics/latency?days=${days}`),
      apiGet<Accuracy>(`/api/analytics/accuracy?days=${days}${sinceQ}`),
      apiGet<FindingSummary[]>("/api/findings?open_only=true&limit=40"),
    ]);
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  const comparison = findings.map((f) => ({
    label: `${f.rule_id} ${f.environment?.slice(0, 4) ?? ""}`,
    context: f.risk_score,
    baseline: f.baseline_score ?? 0,
  }));

  return (
    <>
      <PageHeader title="Analytics" description="Research metrics: detection latency, detection quality on labelled scenarios, static vs context-aware scoring." />
      <form className="mb-4 flex flex-wrap items-end gap-3 text-sm">
        <label className="flex flex-col text-xs text-slate-500">Window (days)
          <input name="days" defaultValue={days} type="number" min={1} max={90} className="mt-1 w-24 rounded-md border border-slate-300 px-2 py-1 text-sm text-slate-900" />
        </label>
        <label className="flex flex-col text-xs text-slate-500">Accuracy: events processed since (UTC)
          <input name="since" defaultValue={since} placeholder="2026-10-08T10:19:00Z" className="mt-1 w-64 rounded-md border border-slate-300 px-2 py-1 text-sm text-slate-900" />
        </label>
        <button className="rounded-md bg-slate-900 px-3 py-1.5 text-sm font-medium text-white">Apply</button>
      </form>

      <Card title={`Detection latency (last ${days} days)`}>
        {Object.keys(latency).length === 0 ? <Empty>No processed events in this window.</Empty> : (
          <Table head={["Source", "Measure", "n", "min", "median", "mean", "p95", "max"]}>
            {Object.entries(latency).flatMap(([source, measures]) =>
              Object.entries(measures).map(([measure, s]) => (
                <tr key={source + measure}>
                  <Td className="text-xs font-medium">{SOURCE_LABELS[source] ?? source}</Td>
                  <Td className="text-xs">{MEASURE_LABELS[measure] ?? measure}</Td>
                  <Td className="tabular-nums">{s.n}</Td>
                  {[s.min, s.median, s.mean, s.p95, s.max].map((v, i) => <Td key={i} className="tabular-nums">{fmtMs(v)}</Td>)}
                </tr>
              )),
            )}
          </Table>
        )}
        <p className="mt-3 text-xs text-slate-500">
          Only <strong>real audit-log events</strong> measure detection latency (RQ1). Synthetic and inventory events have no external event time
          (ingestion = 0 by construction). The latency includes scale-from-zero cold starts.
        </p>
      </Card>

      <div className="mt-6 grid gap-6 xl:grid-cols-2">
        <Card title="Detection quality (labelled synthetic scenarios)">
          {accuracy.events_evaluated === 0 ? <Empty>No labelled scenario events in this window.</Empty> : (
            <>
              <div className="grid grid-cols-3 gap-3 text-center">
                {[["Precision", fmtPct(accuracy.precision)], ["Recall", fmtPct(accuracy.recall)], ["F1", fmtPct(accuracy.f1)]].map(([k, v]) => (
                  <div key={k} className="rounded-md bg-slate-50 p-3"><p className="text-xs text-slate-500">{k}</p><p className="text-xl font-semibold">{v}</p></div>
                ))}
              </div>
              <p className="mt-3 text-sm text-slate-600">
                {accuracy.events_fully_correct}/{accuracy.events_evaluated} events fully correct · TP {accuracy.tp} · FP {accuracy.fp} · FN {accuracy.fn}
              </p>
              <Table head={["Rule", "TP", "FP", "FN", "Precision", "Recall"]}>
                {accuracy.by_rule.map((r) => (
                  <tr key={r.rule_id}>
                    <Td className="text-xs font-medium">{r.rule_id}</Td>
                    <Td>{r.tp}</Td><Td>{r.fp}</Td><Td>{r.fn}</Td>
                    <Td>{fmtPct(r.precision)}</Td><Td>{fmtPct(r.recall)}</Td>
                  </tr>
                ))}
              </Table>
            </>
          )}
          <p className="mt-3 text-xs text-slate-500">
            Labels were written together with the rules: this checks the deployed pipeline against its specification, not real-world accuracy.
            Events processed before the evaluated rules were deployed count as misses; set “since” to exclude them.
          </p>
        </Card>

        <Card title="Static baseline vs context-aware score (open findings)">
          {comparison.length === 0 ? <Empty>No open findings.</Empty> : <ScoreComparisonChart data={comparison} />}
          <p className="mt-2 text-xs text-slate-500">
            Same findings, two models. The baseline gives every finding of a rule the same score; the context-aware model separates them by
            asset, exposure, identity and scope. Mean of shown: context {fmtScore(avg(comparison.map((c) => c.context)))} vs baseline{" "}
            {fmtScore(avg(comparison.map((c) => c.baseline)))}.
          </p>
        </Card>
      </div>
    </>
  );
}

function avg(values: number[]): number | null {
  return values.length ? values.reduce((a, b) => a + b, 0) / values.length : null;
}
