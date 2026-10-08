# Architecture decision log

Short records of decisions and assumptions, so they can be cited in the thesis and revisited.

| # | Decision | Reason | Status |
|---|---|---|---|
| D1 | Pub/Sub, not Kafka | Brief §2.2; serverless, scale-to-zero, native Eventarc integration. Kafka is reconsidered only if an experiment shows Pub/Sub is insufficient. | Accepted |
| D2 | Four backend services (ingestion, analyzer, api, remediation); rules/risk/context are shared libraries | Keeps the system manageable for two students; a separate remediation service allows a separate least-privilege identity. | Accepted |
| D3 | One backend Dockerfile with a `SERVICE` build arg | One dependency set and image recipe; simpler CI. | Accepted |
| D4 | Rules return an unscored `RuleMatch`; the risk engine scores it | Lets the same match be scored by the baseline and the context-aware model for the core research comparison. | Accepted |
| D5 | `Finding` stores both `risk_score` (context-aware) and `baseline_score` (static) | Enables static-vs-contextual analysis directly from stored findings. | Accepted |
| D6 | Health path `/health` (not `/healthz`) | Cloud Run reserves some URL paths ending in `z`. | Accepted |
| D7 | Backend unit tests in `backend/tests`, cross-component tests in top-level `tests/` | Unit tests stay next to code; the top-level folder holds integration, performance and scenario suites. | Accepted |
| D8 | Settings via pydantic-settings; `REMEDIATION_ENABLED=false`, `DRY_RUN=true` defaults covered by tests | Brief §3; makes the safety defaults hard to change by accident. | Accepted |
| D9 | MIT licence | Placeholder choice for an academic open repository. **Change if the university requires otherwise.** | Assumption |
| D10 | Google Cloud SDKs added only in the phase that first needs them | Minimal dependencies (brief §53). | Accepted |
| D11 | Frontend: Next.js App Router + Tailwind v4 + Vitest; no ESLint in Phase 0 | Minimal toolchain; linting can be added in Phase 11. | Accepted |
| D12 | Terraform local state in Phase 0; optional GCS backend documented in Phase 1 | No bucket exists before the lab is bootstrapped. | Accepted |
| D14 | APIs use `deletion_policy = "ABANDON"`; Firestore uses `deletion_policy = "DELETE"` | Destroy shouldn't disable APIs other things may rely on. The provider's Firestore default (ABANDON) would silently leave lab data behind. | Accepted |
| D15 | Separate `secmon-api` identity, in addition to the four identities in the brief | The API needs BigQuery query rights; the analyzer and remediation don't. Keeps each identity minimal. | Accepted |
| D16 | Images built with Cloud Build (API enabled in Phase 1) | No local Docker on the development machine; Cloud Build needs no local daemon. | Accepted |
| D17 | Analyzer uses `roles/iam.securityReviewer` | Read-only and sufficient for policy/key inspection. **Approximation:** broader than needed; revisit with a custom role in Phase 4. | Accepted (to review) |
| D18 | Eventarc audit-log triggers use location `global` | Global triggers match audit events from all regions, so they cover location-less resources (projects, IAM) as well as regional ones (buckets). The docs confirm global triggers can deliver to a regional Cloud Run service. Verified in the lab: project, IAM and bucket events all arrived. | Accepted |
| D19 | Ingestion drops failed operations (`status.code != 0`) | A failed call changes nothing. In the lab, 13 of 25 project `SetIamPolicy` entries were failed Terraform retries, which would otherwise become false positives. | Accepted |
| D20 | Invalid/ignored events are acknowledged (HTTP 200) and logged; publish failures return 503 | Pub/Sub push retries any non-2xx. Retrying a malformed event can never succeed, but a publish failure is transient. | Accepted |
| D21 | `event_id` = hash of `logName`, `insertId` and `timestamp`, not the CloudEvent `ce-id` | It's stable for a given log entry, so duplicates and redeliveries collapse to one ID for analyzer dedup. `ce-id` is a Pub/Sub message ID and is logged as `delivery_id`. | Accepted |
| D22 | Only an allowlisted summary of each audit record is kept (`binding_deltas` or `requested_bindings`, plus selected response fields) | Data minimisation, and key material can't leak. The full record stays in Cloud Logging, referenced by `raw_event_reference`. | Accepted |
| D23 | Ingestion ingress is internal-only, and only `secmon-eventarc` may invoke it | Event spoofing is a main threat to the system itself (threat model). Verified: requests from outside return 404, even with a valid token. | Accepted |
| D24 | Images are deployed pinned by digest via `images.auto.tfvars.json` | Each deployment points at an exact image. Terraform owns the Cloud Run configuration, so console changes show up as drift. | Accepted |
| D25 | Dedup uses a **claim with lease** in Firestore (`PROCESSING` → `DONE`), not a single "seen" flag | Marking as seen before processing loses events when a worker dies mid-way, and marking after allows double processing. With a lease, abandoned claims are taken over after `DEDUP_LEASE_SECONDS`. Observed in the lab: a concurrent duplicate got 409, then was acknowledged as a duplicate. | Accepted |
| D26 | Malformed push messages get **400** (retried, then dead-lettered); ingestion acknowledges malformed events instead | Ingestion receives untrusted, Google-generated input that can never become valid. The analyzer only receives our own messages, so a malformed one is a defect worth keeping in the DLQ for inspection. Costs 5 attempts per poison message. | Accepted |
| D27 | Dedicated `secmon-push` identity for push authentication, separate from the analyzer runtime identity | The push identity only needs `run.invoker` on the analyzer, and the analyzer identity must not be able to invoke itself. | Accepted |
| D28 | Retry backoff 10–300 s and 5 delivery attempts | 5 is the minimum Pub/Sub allows. Poison messages reach the DLQ within minutes, and transient failures still get several minutes of retries. | Accepted |
| D29 | Synthetic events are published straight to the events topic, bypassing ingestion | They exercise exactly the analyzer path used by real events (brief §31) without needing IAM changes. Ingestion has its own fixture-based tests. Synthetic events have `ingestion_latency_ms = 0` by construction. | Accepted |
| D30 | Emulator integration tests live in `backend/tests/integration` and skip unless `SECMON_TEST_*_EMULATOR` is set | They share the backend's import path and fixtures. Separate variable names keep the unit-test isolation fixture from interfering. | Accepted |
| D13 | Synthetic events carry `source=SYNTHETIC`, and findings from them carry `synthetic=true` | Demo/experiment data must never be confused with real events (brief §56). | Accepted |
