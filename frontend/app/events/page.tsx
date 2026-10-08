import { PageHeader } from "@/components/PageHeader";
import { SyntheticToggle } from "@/components/SyntheticToggle";
import { Card, Empty, ErrorBox, SyntheticBadge, Table, Td } from "@/components/ui";
import { fmtDate, fmtMs, shortResource } from "@/lib/format";
import { apiGet, syntheticParam } from "@/lib/server-api";
import type { EventRow } from "@/types";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const ms = (a: string | null, b: string | null) => (a && b ? new Date(b).getTime() - new Date(a).getTime() : null);

export default async function EventsPage({ searchParams }: Props) {
  let rows: EventRow[];
  try {
    rows = await apiGet<EventRow[]>(`/api/events?limit=200&include_synthetic=${syntheticParam(await searchParams)}`);
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  return (
    <>
      <PageHeader title="Events" description="Normalized events processed by the analyzer: audit-log changes, inventory snapshots and synthetic tests." action={<SyntheticToggle />} />
      <Card>
        {rows.length === 0 ? <Empty>No events.</Empty> : (
          <Table head={["Event time", "Source", "Change", "Actor", "Resource", "Rules matched", "Detection latency"]}>
            {rows.map((e) => (
              <tr key={e.event_id}>
                <Td className="whitespace-nowrap text-xs text-slate-500">{fmtDate(e.event_time)}</Td>
                <Td className="text-xs">{e.source === "SYNTHETIC" ? <SyntheticBadge show /> : e.source}</Td>
                <Td className="text-xs">{e.method_name}</Td>
                <Td className="max-w-[12rem] truncate text-xs">{e.principal_email ?? "—"}</Td>
                <Td className="max-w-[16rem] truncate text-xs">{shortResource(e.resource_name)}</Td>
                <Td className="text-xs font-medium">{(e.matched_rules ?? []).join(", ") || "—"}</Td>
                <Td className="whitespace-nowrap text-xs tabular-nums">{e.source === "AUDIT_LOG" ? fmtMs(ms(e.event_time, e.processed_at)) : "—"}</Td>
              </tr>
            ))}
          </Table>
        )}
        <p className="mt-3 text-xs text-slate-400">Detection latency = audit-log timestamp → processed by the analyzer (real events only).</p>
      </Card>
    </>
  );
}
