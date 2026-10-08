import { PageHeader } from "./PageHeader";

interface Props {
  title: string;
  description: string;
  phase: number;
}

export function PagePlaceholder({ title, description, phase }: Props) {
  return (
    <>
      <PageHeader title={title} description={description} />
      <div className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center text-sm text-slate-500">
        This view is built in Phase {phase}.
      </div>
    </>
  );
}
