// Same-origin proxy for browser-side actions (e.g. changing a finding's status).
// The browser never talks to the backend API directly: requests go through this route,
// which forwards the IAP identity and adds the service-to-service token (lib/server-api).

import { NextRequest } from "next/server";

import { apiFetch } from "@/lib/server-api";

const ALLOWED = /^(findings(\/[A-Za-z0-9._-]+(\/status)?)?|me|remediations\/rem-[0-9a-f]{24}\/(approve|reject))$/;

async function forward(req: NextRequest, path: string[]) {
  const joined = path.join("/");
  if (!ALLOWED.test(joined)) {
    return Response.json({ detail: "not found" }, { status: 404 });
  }
  const init: RequestInit = { method: req.method };
  if (req.method === "POST") {
    init.body = await req.text();
    init.headers = { "Content-Type": "application/json" };
  }
  const res = await apiFetch(`/api/${joined}${req.nextUrl.search}`, init);
  return new Response(await res.text(), {
    status: res.status,
    headers: { "Content-Type": res.headers.get("Content-Type") ?? "application/json" },
  });
}

export async function GET(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return forward(req, (await ctx.params).path);
}

export async function POST(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return forward(req, (await ctx.params).path);
}
