import { PagePlaceholder } from "@/components/PagePlaceholder";

export default async function FindingDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return (
    <PagePlaceholder
      title={`Finding ${id}`}
      description="Evidence, risk breakdown (“Why this score?”), CIS/NIST mapping and event timeline."
      phase={7}
    />
  );
}
