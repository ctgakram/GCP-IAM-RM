// Same-origin proxy for browser-side actions (e.g. changing a finding's status).
// The browser never talks to the backend API directly: requests go through this route,
// which forwards the IAP identity and adds the service-to-service token (lib/server-api).

import { NextRequest } from "next/server";

import { checkProxyRequest } from "@/lib/proxy-guard";
import { apiFetch } from "@/lib/server-api";

async function forward(req: NextRequest, path: string[]) {
  const joined = path.join("/");
  // allowlisted path; POST only as a same-origin JSON request (CSRF, see lib/proxy-guard)
  const check = checkProxyRequest({ method: req.method, path: joined, headers: req.headers });
  if (!check.ok) {
    return Response.json({ detail: check.detail }, { status: check.status });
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
