"use client";

import { usePathname, useRouter, useSearchParams } from "next/navigation";

/** Include/exclude synthetic (demo/experiment) data; kept in the URL (?synthetic=0). */
export function SyntheticToggle() {
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  const include = params.get("synthetic") !== "0";

  function toggle() {
    const next = new URLSearchParams(params.toString());
    if (include) next.set("synthetic", "0");
    else next.delete("synthetic");
    router.push(`${pathname}${next.size ? `?${next}` : ""}`);
  }

  return (
    <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600">
      <input type="checkbox" checked={include} onChange={toggle} className="accent-slate-800" />
      Include synthetic data
    </label>
  );
}
