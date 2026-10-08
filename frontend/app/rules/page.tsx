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
        description="Detection rules and the controls they are mapped to. Mappings use Google's published SCC detector mapping (CIS GCP Foundation 3.0) and NIST CSF 2.0; they are not compliance claims."
      />
      <Card>
        <Table head={["Rule", "Static severity", "Open findings", "Framework mappings", "Remediation guidance"]}>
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
              <Td className="text-xs">
                {r.framework_mappings.map((m, i) => (
                  <div key={i}>
                    <span className="text-slate-500">{m.framework} {m.framework_version}:</span> <strong>{m.control_id}</strong> {m.control_title}
                  </div>
                ))}
              </Td>
              <Td className="max-w-xs text-xs text-slate-600">{r.remediation_guidance}</Td>
            </tr>
          ))}
        </Table>
      </Card>
    </>
  );
}
