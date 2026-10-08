import Link from "next/link";

import { PageHeader } from "@/components/PageHeader";
import { SyntheticToggle } from "@/components/SyntheticToggle";
import { Card, Empty, ErrorBox, FindingLink, ScoreCell, SeverityBadge, StatusBadge, SyntheticBadge, Table, Td } from "@/components/ui";
import { fmtDate, shortMember, shortResource } from "@/lib/format";
import { apiGet, syntheticParam } from "@/lib/server-api";
import type { FindingSummary } from "@/types";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const VIEWS = [
  { key: "open", label: "Open" },
  { key: "all", label: "All" },
  { key: "resolved", label: "Resolved" },
];

export default async function FindingsPage({ searchParams }: Props) {
  const sp = await searchParams;
  const view = typeof sp.view === "string" ? sp.view : "open";
  const severity = typeof sp.severity === "string" && SEVERITIES.includes(sp.severity) ? sp.severity : null;
  const sort = sp.sort === "baseline" || sp.sort === "recent" ? sp.sort : "risk";

  const q = new URLSearchParams({ include_synthetic: syntheticParam(sp), sort, limit: "500" });
  if (view === "open") q.set("open_only", "true");
  if (view === "resolved") ["RESOLVED", "REMEDIATED"].forEach((s) => q.append("status", s));
  if (severity) q.set("severity", severity);

  let items: FindingSummary[];
  try {
    items = await apiGet<FindingSummary[]>(`/api/findings?${q}`);
  } catch (e) {
    return <ErrorBox error={e} />;
  }

  const link = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams();
    for (const [k, v] of Object.entries({ view, severity, sort, synthetic: sp.synthetic as string | null, ...patch })) {
      if (v) next.set(k, v);
    }
    return `/findings?${next}`;
  };
  const chip = (active: boolean) =>
    `rounded-md px-2.5 py-1 text-xs font-medium ${active ? "bg-slate-900 text-white" : "bg-white text-slate-700 ring-1 ring-slate-200 hover:bg-slate-50"}`;

  return (
    <>
      <PageHeader title="Findings" description="Detected misconfigurations, ranked by context-aware risk (baseline shown for comparison)." action={<SyntheticToggle />} />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        {VIEWS.map((v) => <Link key={v.key} href={link({ view: v.key })} className={chip(view === v.key)}>{v.label}</Link>)}
        <span className="mx-2 h-4 w-px bg-slate-300" />
        <Link href={link({ severity: null })} className={chip(!severity)}>Any severity</Link>
        {SEVERITIES.map((s) => <Link key={s} href={link({ severity: s })} className={chip(severity === s)}>{s}</Link>)}
        <span className="mx-2 h-4 w-px bg-slate-300" />
        <span className="text-xs text-slate-500">Sort:</span>
        <Link href={link({ sort: "risk" })} className={chip(sort === "risk")}>context risk</Link>
        <Link href={link({ sort: "baseline" })} className={chip(sort === "baseline")}>baseline</Link>
        <Link href={link({ sort: "recent" })} className={chip(sort === "recent")}>recent</Link>
      </div>
      <Card>
        {items.length === 0 ? <Empty>No findings match.</Empty> : (
          <Table head={["Risk", "Severity", "Finding", "Identity", "Resource", "Status", "Last seen"]}>
            {items.map((f) => (
              <tr key={f.finding_id} className="hover:bg-slate-50">
                <Td><ScoreCell score={f.risk_score} baseline={f.baseline_score} /></Td>
                <Td><SeverityBadge severity={f.severity} /></Td>
                <Td>
                  <FindingLink id={f.finding_id}>{f.title}</FindingLink>
                  <div className="mt-0.5 flex items-center gap-2 text-xs text-slate-500">
                    {f.rule_id} · {f.environment ?? "?"} <SyntheticBadge show={f.synthetic} />
                  </div>
                </Td>
                <Td className="max-w-[14rem] truncate text-xs">{shortMember(f.principal)}</Td>
                <Td className="max-w-[16rem] truncate text-xs">{shortResource(f.resource)}</Td>
                <Td><StatusBadge status={f.status} /></Td>
                <Td className="whitespace-nowrap text-xs text-slate-500">{fmtDate(f.last_seen)}</Td>
              </tr>
            ))}
          </Table>
        )}
        <p className="mt-3 text-xs text-slate-400">{items.length} finding(s)</p>
      </Card>
    </>
  );
}
