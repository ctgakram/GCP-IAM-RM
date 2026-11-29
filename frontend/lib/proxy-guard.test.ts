import { describe, expect, it } from "vitest";

import { checkProxyRequest } from "./proxy-guard";

const HOST = "secmon-dashboard-x.a.run.app";

function req(method: string, path: string, h: Record<string, string> = {}) {
  const headers = new Headers(h);
  return { method, path, headers };
}

const sameOrigin = {
  host: HOST,
  origin: `https://${HOST}`,
  "content-type": "application/json",
  "sec-fetch-site": "same-origin",
};

describe("checkProxyRequest", () => {
  it("allows a same-origin JSON POST", () => {
    expect(checkProxyRequest(req("POST", "findings/f-1/status", sameOrigin))).toEqual({ ok: true });
    expect(
      checkProxyRequest(req("POST", `remediations/rem-${"a".repeat(24)}/approve`, sameOrigin)),
    ).toEqual({ ok: true });
  });

  it("allows GET on allowlisted paths without origin checks", () => {
    expect(checkProxyRequest(req("GET", "findings")).ok).toBe(true);
    expect(checkProxyRequest(req("GET", "me")).ok).toBe(true);
  });

  it.each([
    "settings",
    "findings/../settings",
    "findings/..",
    "findings/../status",
    "findings/.hidden",
    "findings/a/b/status",
    "remediations/rem-123/approve",
    "remediations/rem-" + "a".repeat(24) + "/execute",
    "alerts/test",
  ])("refuses path %s", (path) => {
    expect(checkProxyRequest(req("GET", path))).toMatchObject({ ok: false, status: 404 });
  });

  it("refuses a form or text/plain POST (CSRF without preflight)", () => {
    for (const type of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]) {
      const r = checkProxyRequest(req("POST", "findings/f-1/status", { ...sameOrigin, "content-type": type }));
      expect(r).toMatchObject({ ok: false, status: 415 });
    }
    expect(
      checkProxyRequest(req("POST", "findings/f-1/status", { host: HOST, origin: `https://${HOST}` })),
    ).toMatchObject({ ok: false, status: 415 });
  });

  it("refuses a cross-site POST", () => {
    const cross = { ...sameOrigin, origin: "https://evil.example", "sec-fetch-site": "cross-site" };
    expect(checkProxyRequest(req("POST", "findings/f-1/status", cross))).toMatchObject({
      ok: false,
      status: 403,
    });
    const noFetchMeta = { host: HOST, origin: "https://evil.example", "content-type": "application/json" };
    expect(checkProxyRequest(req("POST", "findings/f-1/status", noFetchMeta)).ok).toBe(false);
    const sameSite = { ...sameOrigin, "sec-fetch-site": "same-site" };
    expect(checkProxyRequest(req("POST", "findings/f-1/status", sameSite)).ok).toBe(false);
  });

  it("refuses a POST without or with a malformed Origin", () => {
    const { origin: _o, ...noOrigin } = sameOrigin;
    expect(checkProxyRequest(req("POST", "findings/f-1/status", noOrigin)).ok).toBe(false);
    expect(
      checkProxyRequest(req("POST", "findings/f-1/status", { ...sameOrigin, origin: "null" })).ok,
    ).toBe(false);
  });

  it("uses X-Forwarded-Host when a proxy sets it", () => {
    const h = { ...sameOrigin, host: "0.0.0.0:8080", "x-forwarded-host": HOST };
    expect(checkProxyRequest(req("POST", "findings/f-1/status", h)).ok).toBe(true);
  });
});
