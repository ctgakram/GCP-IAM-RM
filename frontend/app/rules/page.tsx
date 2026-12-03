import Link from "next/link";

import { PageHeader } from "@/components/PageHeader";
import { Card, ErrorBox, SeverityBadge, Table, Td } from "@/components/ui";
import { apiGet } from "@/lib/server-api";
import type { Rule } from "@/types";

export default async function RulesPage() {
  let rules: Rule[];
  try {
    rules = await apiGet<Rule[]>("/api/rules");
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  return (
    <>
      <PageHeader
        title="Rules"
        description="Detection rules with their static severity, open findings and remediation guidance."
      />
      <Card>
        <Table head={["Rule", "Static severity", "Open findings", "Remediation guidance"]}>
          {rules.map((r) => (
            <tr key={r.rule_id}>
              <Td>
                <p className="font-medium">{r.rule_id}</p>
                <p className="text-xs text-slate-600">{r.name}</p>
                {r.equivalent_scc_detector && <p className="mt-1 text-[11px] text-slate-400">SCC equivalent: {r.equivalent_scc_detector}</p>}
              </Td>
              <Td><SeverityBadge severity={r.static_severity} /></Td>
              <Td>
                {r.open_findings ? (
                  <Link href={`/findings?view=open`} className="font-semibold text-red-700 hover:underline">{r.open_findings}</Link>
                ) : <span className="text-slate-400">0</span>}
              </Td>
              <Td className="text-xs text-slate-600">{r.remediation_guidance}</Td>
            </tr>
          ))}
        </Table>
      </Card>
    </>
  );
}
