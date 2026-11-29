# REST API

FastAPI service `backend/api`. The interactive OpenAPI docs are served at `/api/docs`, and the
schema at `/api/openapi.json`.

## Authentication and authorization

No custom login system: Google authenticates the user.

| Mode | Where | How the user is identified |
|---|---|---|
| `AUTH_MODE=iap` (default) | Cloud | The dashboard sits behind Identity-Aware Proxy and forwards IAP's signed JWT (`x-goog-iap-jwt-assertion`). The API verifies the signature (`https://www.gstatic.com/iap/verify/public_key`), the issuer (`https://cloud.google.com/iap`) and the audience (`IAP_AUDIENCE` = `/projects/<number>/locations/<region>/services/<dashboard>`), then reads the `email` claim. |
| `AUTH_MODE=local` | Laptop only | Every request is `LOCAL_USER_EMAIL`. **Refused on Cloud Run** (when `K_SERVICE` is set). |

Roles come from `backend/config/access.yaml`:
- **admin:** read everything, change finding status.
- **viewer:** read-only.
- **unlisted users:** 403.

| Response | Meaning |
|---|---|
| 401 | No identity, or an invalid one |
| 403 | Authenticated, but not authorized |
| 409 | Lifecycle transition not allowed |
| 422 | Invalid input |

Error bodies never contain internal details.

## Endpoints

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/health` | none | liveness, version, safety flags |
| GET | `/api/me` | any | current user, role, data source, remediation flags |
| GET | `/api/findings` | any | list. Filters: `status` (repeatable), `severity` (repeatable), `rule_id`, `open_only`, `include_synthetic`. Sort: `sort=risk\|baseline\|recent`; `limit` ≤ 1000 |
| GET | `/api/findings/{id}` | any | full finding: evidence, risk explanation (`risk.components`, `risk.primary_contributors`), framework mappings, status history |
| POST | `/api/findings/{id}/status` | **admin** | manual transition to `ACKNOWLEDGED`, `SUPPRESSED`, `OPEN` or `REMEDIATION_PENDING`, with an optional `note`. `RESOLVED`/`REOPENED` are set by the system only. |
| GET | `/api/identities` | any | risk per identity (open/total findings, highest severity, privileged roles, resources) |
| GET | `/api/resources` | any | risk and context per resource (environment, sensitivity, public access prevention) |
| GET | `/api/risk/summary` | any | KPI counts, open findings by severity, exposure summary, top identities/resources, average context-aware vs baseline score |
| GET | `/api/risk/trends` | any | per day: new/reopened findings by severity, average context-aware and baseline score (`days` ≤ 90) |
| GET | `/api/events` | any | recent normalized events with matched rules (BigQuery `events`) |
| GET | `/api/rules`, `/api/rules/{id}` | any | rule metadata, static severity, framework mappings, open finding count |
| GET | `/api/remediations` | any | remediation records, newest first (`include_synthetic`, `limit`) |
| GET | `/api/remediations/{id}` | any | one record: policy checks, original/intended/resulting state, timestamps, audit trail, rollback commands |
| POST | `/api/remediations/{id}/approve` | **admin** | only from `AWAITING_APPROVAL`; re-checks the policy against the current finding (`409` if it fails), records the approver and sends the request to the remediation service. With execution switched off the outcome is `BLOCKED`. Calling it again on an `APPROVED` record re-sends the request (`502` if the hand-off failed). |
| POST | `/api/remediations/{id}/reject` | **admin** | only from `AWAITING_APPROVAL`; optional `note` |
| GET | `/api/analytics/latency` | any | min/median/mean/p95/max of `event → ingestion` and `event → analyzer done`, per event source |
| GET | `/api/analytics/accuracy` | any | TP/FP/FN, precision, recall, F1 on labelled synthetic scenarios. `since` excludes events processed before the evaluated rules were deployed. |
| GET | `/api/settings` | any | read-only view of the risk model, thresholds, identities, network policy, remediation flags |

All list endpoints accept `include_synthetic=false` to show real data only.

## Data sources

| `API_DATA_SOURCE` | Findings/assets | Events/history/analytics |
|---|---|---|
| `auto` + `APP_ENV=lab` | Firestore | BigQuery |
| `auto` + `APP_ENV=local`, or `demo` | in-memory demo dataset (`backend/demo/seed.py`) | derived from the demo dataset |
| `gcp` | Firestore | BigQuery (e.g. a laptop reading the lab with ADC) |

## Security headers

Every response sets `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
`Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Strict-Transport-Security` and a
Content Security Policy (`default-src 'none'`; the Swagger page `/api/docs` gets a policy that
allows its CDN script). CORS is restricted to `CORS_ALLOWED_ORIGINS`, without credentials. In
normal use the browser never calls the API directly: the dashboard's same-origin proxy
(`/api/...` in Next.js) forwards only an allowlisted set of paths, and a POST only when it is
a same-origin JSON request (CSRF protection, `frontend/lib/proxy-guard.ts`).

## Rate limits

Per authenticated user and API instance: `API_RATE_LIMIT_PER_MINUTE` requests (default 240)
and, for state changes, `API_WRITE_RATE_LIMIT_PER_MINUTE` (default 30). Over the limit the API
returns `429` with `Retry-After`. `0` switches a limit off.

## Examples (local mode)

```powershell
Invoke-RestMethod http://localhost:8000/api/risk/summary?include_synthetic=false
Invoke-RestMethod http://localhost:8000/api/findings/<id>
Invoke-RestMethod http://localhost:8000/api/findings/<id>/status -Method Post -ContentType application/json `
  -Body '{"status":"ACKNOWLEDGED","note":"triaged"}'
```
