// Server-side calls from the dashboard to the backend API.
//
// Identity: in the cloud the dashboard runs behind IAP, which adds a signed JWT
// (x-goog-iap-jwt-assertion) to every request. It is forwarded unchanged, and the API
// verifies it and applies the user's role. Service-to-service: when API_AUDIENCE is set
// (Cloud Run), an ID token for the API is fetched from the metadata server, so the API
// can stay internal and IAM-protected. Locally neither applies (API in AUTH_MODE=local).

import "server-only";
import { headers } from "next/headers";

const API_BASE_URL = process.env.API_BASE_URL ?? "http://127.0.0.1:8000";
const API_AUDIENCE = process.env.API_AUDIENCE;

let cachedToken: { value: string; expires: number } | null = null;

async function serviceToken(): Promise<string | null> {
  if (!API_AUDIENCE) return null;
  if (cachedToken && cachedToken.expires > Date.now()) return cachedToken.value;
  const url =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity" +
    `?audience=${encodeURIComponent(API_AUDIENCE)}`;
  const res = await fetch(url, { headers: { "Metadata-Flavor": "Google" }, cache: "no-store" });
  if (!res.ok) throw new Error(`metadata identity token request failed: ${res.status}`);
  const value = await res.text();
  cachedToken = { value, expires: Date.now() + 45 * 60 * 1000 }; // tokens live 1 h
  return value;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const incoming = await headers();
  const outgoing = new Headers(init.headers);
  outgoing.set("Accept", "application/json");
  const assertion = incoming.get("x-goog-iap-jwt-assertion");
  if (assertion) outgoing.set("x-goog-iap-jwt-assertion", assertion);
  const token = await serviceToken();
  if (token) outgoing.set("Authorization", `Bearer ${token}`);
  return fetch(`${API_BASE_URL}${path}`, { ...init, headers: outgoing, cache: "no-store" });
}

export async function apiGet<T>(path: string): Promise<T> {
  const res = await apiFetch(path);
  if (!res.ok) {
    let detail = res.statusText;
    try {
      detail = (await res.json()).detail ?? detail;
    } catch {
      /* non-JSON error */
    }
    throw new ApiError(res.status, `${path}: ${res.status} ${detail}`);
  }
  return (await res.json()) as T;
}

/** "include synthetic" flag from a page's search params (default: include). */
export function syntheticParam(sp: Record<string, string | string[] | undefined>): string {
  return sp.synthetic === "0" ? "false" : "true";
}
