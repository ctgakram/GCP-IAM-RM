import { PageHeader } from "@/components/PageHeader";
import { SyntheticToggle } from "@/components/SyntheticToggle";
import { Card, Empty, ErrorBox, SeverityBadge, SyntheticBadge, Table, Td } from "@/components/ui";
import { fmtDate, fmtScore, shortResource } from "@/lib/format";
import { apiGet, syntheticParam } from "@/lib/server-api";
import type { IdentityRow } from "@/types";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function IdentitiesPage({ searchParams }: Props) {
  let rows: IdentityRow[];
  try {
    rows = await apiGet<IdentityRow[]>(`/api/identities?include_synthetic=${syntheticParam(await searchParams)}`);
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  return (
    <>
      <PageHeader
        title="Identities"
        description="Infrastructure risk attached to each identity's access. This is a view of configuration risk, not a judgement about any person."
        action={<SyntheticToggle />}
      />
      <Card>
        {rows.length === 0 ? <Empty>No identities with findings.</Empty> : (
          <Table head={["Identity", "Type", "Risk", "Open / total", "Highest", "Privileged roles", "Resources", "Last change"]}>
            {rows.map((r) => (
              <tr key={r.identity}>
                <Td className="max-w-xs break-all text-xs font-medium">{r.identity} <SyntheticBadge show={r.synthetic} /></Td>
                <Td className="text-xs">{r.kind}</Td>
                <Td className="font-semibold tabular-nums">{fmtScore(r.risk_score)}</Td>
                <Td className="tabular-nums">{r.open_findings} / {r.total_findings}</Td>
                <Td><SeverityBadge severity={r.highest_severity} /></Td>
                <Td className="text-xs">{r.privileged_roles.join(", ") || "—"}</Td>
                <Td className="max-w-[16rem] text-xs">{r.resources.map(shortResource).join(", ")}</Td>
                <Td className="whitespace-nowrap text-xs text-slate-500">{fmtDate(r.last_seen)}</Td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}
