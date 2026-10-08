import { PageHeader } from "@/components/PageHeader";
import { SyntheticToggle } from "@/components/SyntheticToggle";
import { Card, Empty, ErrorBox, SeverityBadge, SyntheticBadge, Table, Td } from "@/components/ui";
import { fmtScore, shortResource } from "@/lib/format";
import { apiGet, syntheticParam } from "@/lib/server-api";
import type { ResourceRow } from "@/types";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

function pap(value: boolean | null) {
  if (value === null) return <span className="text-slate-400">unknown</span>;
  return value ? <span className="text-emerald-700">enforced</span> : <span className="text-red-700">not enforced</span>;
}

export default async function ResourcesPage({ searchParams }: Props) {
  let rows: ResourceRow[];
  try {
    rows = await apiGet<ResourceRow[]>(`/api/resources?include_synthetic=${syntheticParam(await searchParams)}`);
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  return (
    <>
      <PageHeader title="Resources" description="Risk and context per GCP resource (environment and sensitivity drive the asset component of the score)." action={<SyntheticToggle />} />
      <Card>
        {rows.length === 0 ? <Empty>No resources seen yet.</Empty> : (
          <Table head={["Resource", "Kind", "Environment", "Sensitivity", "Public access prevention", "Risk", "Open / total", "Highest", "Open rules"]}>
            {rows.map((r) => (
              <tr key={r.resource}>
                <Td className="max-w-xs break-all text-xs font-medium">{shortResource(r.resource)} <SyntheticBadge show={r.synthetic} /></Td>
                <Td className="text-xs">{r.kind ?? "—"}</Td>
                <Td className="text-xs">{r.environment ?? "—"}</Td>
                <Td className="text-xs">{r.sensitivity ?? "—"}</Td>
                <Td className="text-xs">{r.kind === "gcs_bucket" ? pap(r.public_access_prevention_enforced) : "—"}</Td>
                <Td className="font-semibold tabular-nums">{r.open_findings ? fmtScore(r.risk_score) : "—"}</Td>
                <Td className="tabular-nums">{r.open_findings} / {r.total_findings}</Td>
                <Td><SeverityBadge severity={r.highest_severity} /></Td>
                <Td className="text-xs">{r.rules.join(", ") || "—"}</Td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}
