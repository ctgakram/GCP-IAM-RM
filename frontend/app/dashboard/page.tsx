import Link from "next/link";

import { RiskTrendChart } from "@/components/charts";
import { PageHeader } from "@/components/PageHeader";
import { SyntheticToggle } from "@/components/SyntheticToggle";
import { Card, Empty, ErrorBox, SeverityBadge, Stat, Table, Td } from "@/components/ui";
import { fmtDate, fmtScore, shortMember, shortResource } from "@/lib/format";
import { apiGet, syntheticParam } from "@/lib/server-api";
import type { EventRow, Summary, TrendPoint } from "@/types";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const EXPOSURE_LABELS: Record<string, string> = {
  public_buckets: "Public buckets",
  external_principals: "External principals with privileged access",
  sensitive_resources_exposed: "Sensitive resources exposed",
  high_risk_iam_assignments: "High-risk IAM assignments",
  internet_exposed_ports: "Internet-exposed firewall rules",
};

export default async function DashboardPage({ searchParams }: Props) {
  const syn = syntheticParam(await searchParams);
  let summary: Summary, trend: TrendPoint[], events: EventRow[];
  try {
    [summary, trend, events] = await Promise.all([
      apiGet<Summary>(`/api/risk/summary?include_synthetic=${syn}`),
      apiGet<TrendPoint[]>(`/api/risk/trends?days=14&include_synthetic=${syn}`),
      apiGet<EventRow[]>(`/api/events?limit=8&include_synthetic=${syn}`),
    ]);
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  const sev = summary.by_severity;

  return (
    <>
      <PageHeader title="Dashboard" description="Security posture of the monitored lab project." action={<SyntheticToggle />} />

      <section className="grid grid-cols-2 gap-3 sm:grid-cols-4 xl:grid-cols-7">
        <Stat label="Total findings" value={summary.total_findings} />
        <Stat label="Critical (open)" value={sev.CRITICAL} tone="text-red-700" />
        <Stat label="High (open)" value={sev.HIGH} tone="text-orange-600" />
        <Stat label="Medium (open)" value={sev.MEDIUM} tone="text-amber-600" />
        <Stat label="Low (open)" value={sev.LOW} tone="text-slate-600" />
        <Stat label="Open" value={summary.open_findings} />
        <Stat label="Resolved" value={summary.resolved_findings} tone="text-emerald-700" />
      </section>

      <section className="mt-3 grid gap-3 sm:grid-cols-2">
        <Stat label="Average open risk, context-aware" value={fmtScore(summary.average_open_risk)} hint="weighted 6-component model (ctx-1.0)" />
        <Stat label="Average open risk, static baseline" value={fmtScore(summary.average_open_baseline)} hint="fixed score per rule severity" />
      </section>

      <Card title="Risk trend (14 days)" className="mt-6">
        <RiskTrendChart data={trend} />
      </Card>

      <div className="mt-6 grid gap-6 xl:grid-cols-2">
        <Card title="Top risky identities" action={<Link href="/identities" className="text-xs text-slate-500 hover:underline">all</Link>}>
          {summary.top_identities.length === 0 ? <Empty>No identities with findings.</Empty> : (
            <Table head={["Identity", "Risk", "Open", "Highest"]}>
              {summary.top_identities.map((i) => (
                <tr key={i.identity}>
                  <Td className="max-w-xs truncate">{shortMember(i.identity)}</Td>
                  <Td className="tabular-nums font-semibold">{fmtScore(i.risk_score)}</Td>
                  <Td>{i.open_findings}</Td>
                  <Td><SeverityBadge severity={i.highest_severity} /></Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>

        <Card title="Top risky resources" action={<Link href="/resources" className="text-xs text-slate-500 hover:underline">all</Link>}>
          {summary.top_resources.length === 0 ? <Empty>No resources with findings.</Empty> : (
            <Table head={["Resource", "Risk", "Open", "Rules"]}>
              {summary.top_resources.map((r) => (
                <tr key={r.resource}>
                  <Td className="max-w-xs truncate">{shortResource(r.resource)}</Td>
                  <Td className="tabular-nums font-semibold">{fmtScore(r.risk_score)}</Td>
                  <Td>{r.open_findings}</Td>
                  <Td className="text-xs text-slate-500">{r.rules.join(", ")}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>

        <Card title="Exposure summary (open findings)">
          <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {Object.entries(summary.exposure).map(([k, v]) => (
              <div key={k} className="flex items-center justify-between rounded-md bg-slate-50 px-3 py-2">
                <dt className="text-sm text-slate-600">{EXPOSURE_LABELS[k] ?? k}</dt>
                <dd className={`text-lg font-semibold ${v ? "text-red-700" : "text-slate-400"}`}>{v}</dd>
              </div>
            ))}
          </dl>
        </Card>

        <Card title="Recent IAM and configuration changes" action={<Link href="/events" className="text-xs text-slate-500 hover:underline">all</Link>}>
          {events.length === 0 ? <Empty>No events yet.</Empty> : (
            <Table head={["Time", "Change", "Resource", "Rules"]}>
              {events.map((e) => (
                <tr key={e.event_id}>
                  <Td className="whitespace-nowrap text-xs text-slate-500">{fmtDate(e.event_time)}</Td>
                  <Td className="text-xs">{e.method_name.split(".").slice(-1)[0]}</Td>
                  <Td className="max-w-[14rem] truncate text-xs">{shortResource(e.resource_name)}</Td>
                  <Td className="text-xs font-medium">{(e.matched_rules ?? []).join(", ") || "—"}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
      </div>
    </>
  );
}
