// Request checks for the same-origin API proxy (app/api/[...path]/route.ts), Phase 11.
//
// The dashboard is behind IAP, which authenticates the browser with a cookie. A page on
// another site could make the browser send a "simple" cross-site POST (a form, text/plain
// body) that carries this cookie (cross-site request forgery). The proxy therefore only
// forwards a POST that
//   * declares a JSON body (a cross-site JSON POST needs a CORS preflight, which the
//     dashboard never grants), and
//   * comes from the dashboard's own origin (Origin header, and Sec-Fetch-Site when the
//     browser sends it).

export const ALLOWED_PATH =
  // an ID may contain dots but not start with one, so "." and ".." segments never pass
  /^(findings(\/[A-Za-z0-9_-][A-Za-z0-9._-]*(\/status)?)?|me|remediations\/rem-[0-9a-f]{24}\/(approve|reject))$/;

export interface GuardInput {
  method: string;
  path: string;
  headers: { get(name: string): string | null };
}

export type GuardResult = { ok: true } | { ok: false; status: number; detail: string };

/** Host the browser used: Cloud Run passes it in Host; a proxy in front may set X-Forwarded-Host. */
function requestHost(headers: GuardInput["headers"]): string | null {
  const forwarded = headers.get("x-forwarded-host");
  return (forwarded ? forwarded.split(",")[0] : headers.get("host"))?.trim().toLowerCase() ?? null;
}

export function checkProxyRequest({ method, path, headers }: GuardInput): GuardResult {
  if (!ALLOWED_PATH.test(path)) {
    return { ok: false, status: 404, detail: "not found" };
  }
  if (method !== "POST") {
    return { ok: true };
  }
  const type = (headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
  if (type !== "application/json") {
    return { ok: false, status: 415, detail: "JSON body required" };
  }
  const site = headers.get("sec-fetch-site");
  if (site !== null && site !== "same-origin") {
    return { ok: false, status: 403, detail: "cross-site request refused" };
  }
  const origin = headers.get("origin");
  const host = requestHost(headers);
  let originHost: string | null = null;
  try {
    originHost = origin ? new URL(origin).host.toLowerCase() : null;
  } catch {
    originHost = null;
  }
  if (!originHost || !host || originHost !== host) {
    return { ok: false, status: 403, detail: "cross-site request refused" };
  }
  return { ok: true };
}
