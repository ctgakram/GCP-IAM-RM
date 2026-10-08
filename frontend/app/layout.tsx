import type { Metadata } from "next";
import type { ReactNode } from "react";

import { Sidebar } from "@/components/Sidebar";
import { apiGet } from "@/lib/server-api";
import type { Me } from "@/types";

import "./globals.css";

export const metadata: Metadata = {
  title: "GCP Security Monitor",
  description: "Context-aware risk scoring for GCP IAM misconfigurations (research prototype)",
};

export const dynamic = "force-dynamic";

async function loadMe(): Promise<Me | null> {
  try {
    return await apiGet<Me>("/api/me");
  } catch {
    return null;
  }
}

export default async function RootLayout({ children }: { children: ReactNode }) {
  const me = await loadMe();
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased">
        <div className="flex min-h-screen">
          <Sidebar />
          <div className="flex min-w-0 flex-1 flex-col">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-200 bg-amber-50 px-6 py-2 text-xs text-amber-900">
              <span>
                Research prototype · monitors a dedicated GCP lab project ·{" "}
                {me?.data_source === "demo" ? (
                  <strong>DEMO DATA (offline, synthetic)</strong>
                ) : me ? (
                  <strong>live lab data</strong>
                ) : (
                  <strong>API unavailable</strong>
                )}
                {me && ` · remediation ${me.remediation_enabled ? "ENABLED" : "disabled"}${me.dry_run ? " (dry-run)" : ""}`}
              </span>
              {me && (
                <span>
                  {me.email} · <strong>{me.role}</strong>
                </span>
              )}
            </div>
            <main className="flex-1 px-6 py-6 lg:px-8">{children}</main>
          </div>
        </div>
      </body>
    </html>
  );
}
