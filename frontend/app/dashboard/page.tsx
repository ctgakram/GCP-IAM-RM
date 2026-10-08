import { PageHeader } from "@/components/PageHeader";

const KPIS = ["Total findings", "Critical", "High", "Medium", "Low", "Open", "Resolved"];

const PANELS = [
  "Risk trend",
  "Recent IAM changes",
  "Top risky identities",
  "Top risky resources",
  "Exposure summary",
];

export default function DashboardPage() {
  return (
    <>
      <PageHeader
        title="Dashboard"
        description="Security posture overview for the monitored lab project."
      />
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-4 xl:grid-cols-7">
        {KPIS.map((label) => (
          <div key={label} className="rounded-lg border border-slate-200 bg-white p-4">
            <p className="text-xs font-medium text-slate-500">{label}</p>
            <p className="mt-1 text-2xl font-semibold text-slate-400">—</p>
          </div>
        ))}
      </section>
      <section className="mt-6 grid gap-4 lg:grid-cols-2">
        {PANELS.map((title) => (
          <div key={title} className="rounded-lg border border-slate-200 bg-white p-4">
            <h2 className="text-sm font-semibold text-slate-800">{title}</h2>
            <p className="mt-6 mb-6 text-center text-xs text-slate-400">
              Connected to live data in Phase 7
            </p>
          </div>
        ))}
      </section>
    </>
  );
}
