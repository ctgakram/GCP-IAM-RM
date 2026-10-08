import { PagePlaceholder } from "@/components/PagePlaceholder";

export default function FindingsPage() {
  return (
    <PagePlaceholder
      title="Findings"
      description="All detected misconfigurations with risk score, severity and status."
      phase={7}
    />
  );
}
