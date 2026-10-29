import { PageHeader } from "@/components/PageHeader";
import { Card, ErrorBox, Table, Td } from "@/components/ui";
import { COMPONENT_LABELS } from "@/lib/format";
import { apiGet } from "@/lib/server-api";
import type { PlatformSettings } from "@/types";

export default async function SettingsPage() {
  let s: PlatformSettings;
  try {
    s = await apiGet<PlatformSettings>("/api/settings");
  } catch (e) {
    return <ErrorBox error={e} />;
  }
  return (
    <>
      <PageHeader
        title="Settings"
        description="Read-only view of the configuration in use. Changes are made in backend/config/*.yaml and deployment settings (version-controlled), not here."
      />
      <div className="grid gap-6 xl:grid-cols-2">
        <Card title={`Risk model ${s.risk_model.version}`}>
          <Table head={["Component", "Weight"]}>
            {Object.entries(s.risk_model.weights).map(([k, w]) => (
              <tr key={k}><Td>{COMPONENT_LABELS[k] ?? k}</Td><Td className="tabular-nums">{w}</Td></tr>
            ))}
          </Table>
          <p className="mt-3 text-xs text-slate-500">
            Baseline scores: {Object.entries(s.risk_model.baseline_scores).map(([k, v]) => `${k} ${v}`).join(" · ")}
          </p>
        </Card>

        <Card title="Severity bands and thresholds">
          <p className="text-sm">Low &lt; {s.severity_thresholds.medium} ≤ Medium &lt; {s.severity_thresholds.high} ≤ High &lt; {s.severity_thresholds.critical} ≤ Critical</p>
          <p className="mt-2 text-sm">Service-account key maximum age: {s.service_account_key_max_age_days} days</p>
          <p className="mt-2 text-sm">Forbidden internet-facing ports: {s.network_policy.forbidden_ports.join(", ")}</p>
        </Card>

        <Card title="Internal identities">
          <ul className="list-disc pl-5 text-sm">
            {s.internal_identities.internal_emails.map((e) => <li key={e}>{e}</li>)}
          </ul>
          <p className="mt-2 text-xs text-slate-500">Plus: {s.internal_identities.internal_service_account_patterns.join(", ")}</p>
        </Card>

        <Card title="Safety and data">
          <p className="text-sm">Remediation: <strong>{s.remediation.enabled ? "enabled" : "disabled"}</strong>, {s.remediation.dry_run ? "dry-run" : "execute"}</p>
          <p className="mt-2 text-sm">Default environment: {s.asset_defaults.environment} · default sensitivity: {s.asset_defaults.sensitivity}</p>
          <p className="mt-2 text-sm">Data source: {s.data_source}</p>
        </Card>

        <Card title="Remediation policy">
          <ul className="space-y-1 text-sm">
            <li>Admin approval: <strong>{s.remediation.policy.require_approval ? "always required" : "—"}</strong></li>
            <li>Minimum risk score: <strong>{s.remediation.policy.require_score_at_least}</strong></li>
            <li>Environments: {s.remediation.policy.allowed_environments.join(", ")}</li>
            <li>Synthetic findings: {s.remediation.policy.allow_synthetic ? "allowed (demo)" : "never"}</li>
          </ul>
          <ul className="mt-3 space-y-1 text-xs text-slate-600">
            {Object.entries(s.remediation.policy.actions).map(([rule, a]) => (
              <li key={rule}>
                <strong>{rule}</strong> → <code>{a.action}</code> on {a.allowed_resource_patterns.join(", ")}
                {a.required_label && <> with label <code>{a.required_label.key}={a.required_label.value}</code></>}
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}
