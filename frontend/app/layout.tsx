import type { Metadata } from "next";
import type { ReactNode } from "react";

import { Sidebar } from "@/components/Sidebar";

import "./globals.css";

export const metadata: Metadata = {
  title: "GCP Security Monitor",
  description: "Context-aware risk scoring for GCP IAM misconfigurations (research prototype)",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased">
        <div className="flex min-h-screen">
          <Sidebar />
          <div className="flex min-w-0 flex-1 flex-col">
            <div className="border-b border-amber-200 bg-amber-50 px-6 py-2 text-xs text-amber-800">
              Research prototype: monitors a dedicated GCP lab project only. Remediation is
              dry-run by default.
            </div>
            <main className="flex-1 px-6 py-6 lg:px-8">{children}</main>
          </div>
        </div>
      </body>
    </html>
  );
}
