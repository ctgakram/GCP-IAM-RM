# Architecture

> Status: implemented and deployed in the lab project (Phases 0–11). GCP event types, IAM
> roles and API behaviour were verified against the official Google Cloud documentation in
> the phase that implemented them ([decisions.md](decisions.md)).

## 1. Purpose and scope

A lightweight, GCP-native monitor for a **defined set** of high-impact IAM and
configuration misconfigurations in a **dedicated lab project**. It detects changes in
near real time, scores each finding with a **context-aware 0–100 risk model**, explains
the score, alerts, and can perform **tightly controlled** remediation.

It is a focused research prototype. It does not reproduce or replace Security Command
Center, and is not a general CSPM/CNAPP platform.

The research contribution is the **context-aware risk scoring model** (see
`risk-model.md`, Phase 5). The event-driven pipeline is the delivery mechanism that
makes the model measurable in near real time.

## 2. High-level architecture

```mermaid
flowchart TD
    subgraph GCP["Monitored lab GCP project"]
        CHG["IAM / resource change<br/>(admin, test script)"]
        AL["Cloud Audit Logs<br/>(Admin Activity)"]
        CAI["Cloud Asset Inventory<br/>(current IAM / resource state)"]
    end

    subgraph PLATFORM["Monitoring platform (Cloud Run, scale-to-zero)"]
        EA["Eventarc trigger"]
        ING["Ingestion service<br/>validate · normalize · stamp"]
        PS[("Pub/Sub<br/>security-events")]
        DLQ[("Dead-letter topic")]
        AN["Analyzer service"]
        subgraph ENGINE["Analyzer internals"]
            DED["Deduplicator"]
            ENR["Context Enricher"]
            RUL["Rule Engine"]
            RSK["Risk Engine<br/>baseline + context-aware"]
            FM["Finding Manager"]
            AM["Alert Manager"]
            RM["Remediation policy check"]
        end
        REM["Remediation service<br/>(separate identity)"]
        API["API service"]
        UI["Next.js dashboard"]
    end

    FS[("Firestore<br/>current state")]
    BQ[("BigQuery<br/>history / analytics")]
    NOTIFY["Email / Slack"]

    CHG --> AL --> EA --> ING --> PS --> AN
    PS -. failed after retries .-> DLQ
    DLQ -. "scheduled replay (valid events, ≤ 3×)" .-> PS
    DLQ -. dead_letter_message_count .-> MON["Cloud Monitoring<br/>alert → e-mail"]
    SCH["Cloud Scheduler<br/>hourly scan · replay · digest"] --> AN
    AN --> DED --> ENR --> RUL --> RSK --> FM
    ENR <-- current state --> CAI
    FM --> FS
    FM --> BQ
    FM --> AM --> NOTIFY
    FM --> RM -->|"allowlisted, approved"| REM
    REM -->|"predefined action + verify"| GCP
    REM --> FS
    API --> FS
    API --> BQ
    UI --> API
```

## 3. Event flow

```mermaid
sequenceDiagram
    autonumber
    participant Admin as Admin / test script
    participant GCP as GCP API + Audit Logs
    participant EA as Eventarc
    participant ING as Ingestion
    participant PS as Pub/Sub
    participant AN as Analyzer
    participant CAI as Asset Inventory
    participant DB as Firestore / BigQuery
    participant AL as Alert channels
    participant REM as Remediation

    Admin->>GCP: SetIamPolicy (e.g. grant roles/owner)
    GCP->>EA: Audit log entry (event_time)
    EA->>ING: CloudEvent (authenticated push)
    ING->>ING: validate, normalize, receive_time
    ING->>PS: publish NormalizedSecurityEvent
    ING-->>EA: 2xx (fast)
    PS->>AN: push (at-least-once)
    AN->>DB: event_id seen? (dedup)
    AN->>CAI: fetch current policy / labels
    AN->>AN: rules -> RuleMatch -> risk score + explanation
    AN->>DB: upsert finding, append history
    AN->>AL: alert if severity >= threshold (cooldown, digest for MEDIUM)
    AN->>REM: proposal = record ID only (policy + allowlist permit)
    REM->>GCP: dry run: read live state, record original / intended
    Note over REM: AWAITING_APPROVAL; an admin approves in the dashboard (API)
    REM->>REM: re-check policy + approver; BLOCKED if execution is switched off
    REM->>GCP: predefined action, then re-read state (verification)
    REM->>DB: remediation record (before/after, actor, result), finding REMEDIATED
```

Timestamps are recorded at each step: event time, receive time, finding time, alert
time, remediation time, verification time. These give the latency metrics for RQ1 and RQ3.

## 4. Components

| Component | Runs as | Responsibility | Must NOT |
|---|---|---|---|
| Ingestion | Cloud Run (`backend/ingestion`) | Receive Eventarc CloudEvents, validate, normalize to `NormalizedSecurityEvent`, stamp `receive_time`, publish to Pub/Sub, log | Run rules or call slow APIs |
| Analyzer | Cloud Run (`backend/analyzer`), Pub/Sub push | Dedup, enrich context, run rules, score risk, persist findings, raise alerts, evaluate remediation policy | Hold permissions to change IAM |
| Rule Engine | library (`backend/rules`) | `SecurityRule.applies/evaluate` → `RuleMatch` with evidence | Assign risk scores |
| Risk Engine | library (`backend/risk`) | Baseline (static) and context-aware weighted scores, severity band, explanation | Hard-code weights in business logic |
| Context Enricher | library (`backend/services`) | Labels, asset classification config, Cloud Asset Inventory lookups, effective-exposure controls | Trust event content as the only truth |
| Remediation | Cloud Run (`backend/remediation`) | Execute **predefined**, **allowlisted** actions after policy and authorization checks, verify, record | Accept an action chosen by event content |
| API | Cloud Run (`backend/api`) | REST API + OpenAPI for the dashboard; remediation approval endpoint | Be publicly reachable without auth |
| Dashboard | Cloud Run (`frontend`) | Findings, "Why this score?", identities, resources, events, analytics | Expose raw sensitive payloads |

Only four backend services are used, which is manageable for a two-person team.
Rules, risk and context logic are shared libraries inside the backend codebase, not
separate services.

## 5. Data model (summary)

- **NormalizedSecurityEvent**: `backend/models/events.py`. One shape for every
  source (`AUDIT_LOG`, `ASSET_INVENTORY`, `SYNTHETIC`).
- **RuleMatch**: `backend/rules/base.py`. The rule's verdict and evidence, unscored.
- **Finding**: `backend/models/findings.py`. Persisted result with `risk_score`
  (context-aware), `baseline_score` (static), `risk_components`, framework mappings
  and lifecycle timestamps.

| Store | Holds | Why |
|---|---|---|
| Firestore | findings, assets, risk_scores, remediation_actions, alert_history, system_configuration, processed event IDs | Low-latency current state for the dashboard, serverless |
| BigQuery | events, findings_history, risk_history, remediation_history, alert_history (date-partitioned, with expiration) | Cheap historical analytics and experiment evaluation |

## 6. Trust boundaries

```mermaid
flowchart LR
    subgraph TB1["Boundary 1: Google-managed"]
        AL["Audit Logs"] --> EA["Eventarc"]
    end
    subgraph TB2["Boundary 2: Platform services (private Cloud Run, IAM-authenticated)"]
        ING["Ingestion"] --> PS[("Pub/Sub")] --> AN["Analyzer"]
    end
    subgraph TB3["Boundary 3: Privileged"]
        REM["Remediation<br/>(only identity with write IAM perms)"]
    end
    subgraph TB4["Boundary 4: Users"]
        U["Admin / read-only user"] --> UI["Dashboard"] --> API["API"]
    end
    EA -->|"OIDC-authenticated push"| ING
    AN -->|"policy-approved request"| REM
    API -->|"approve (admin role)"| REM
```

| Boundary crossing | Threat | Control (implemented) |
|---|---|---|
| Eventarc → Ingestion | Spoofed / forged events | Cloud Run IAM; only `secmon-eventarc` may invoke; internal ingress; strict schema validation |
| Ingestion → Pub/Sub → Analyzer | Fake events, replay / duplicates | Topic publishers: `secmon-ingestion` (+ `secmon-analyzer` for dead-letter replay); OIDC push as `secmon-push`; event-ID dedup with Firestore claim/lease; idempotent finding upsert |
| Analyzer → Remediation | Event-driven arbitrary IAM change | Message carries only a record ID; fixed action catalogue, allowlist + live label, score threshold, admin approval, execution off by default, IAM condition on the only write role |
| User → Dashboard → API | Unauthorized access / approval, CSRF | IAP (Google sign-in); API verifies the IAP JWT and applies admin / viewer roles; same-origin JSON-only proxy for state changes; per-user rate limits; CSP |
| Platform → alert channels | Alert manipulation | Untrusted fields escaped (Slack); plain-text e-mail with rule-title subjects; cooldown and rate limit |
| Any → logs | Secret / PII leakage | Structured logs with secret redaction; summarized payloads |

The full analysis (threats T1–T11, tests, residual risks) is in [threat-model.md](threat-model.md).

## 7. Service identities (least privilege)

| Identity | Purpose | Permission scope (every role justified in [iam.md](iam.md)) |
|---|---|---|
| `secmon-ingestion` | Receive events, publish | Pub/Sub publisher on `security-events` only |
| `secmon-analyzer` | Analyze and persist | Firestore user; BigQuery data editor on one dataset; read-only asset / IAM / bucket-metadata viewing; publisher on `remediation-requests`; dead-letter replay (publisher on `security-events`, subscriber on the inspection subscription) |
| `secmon-api` | Dashboard API | Firestore user; BigQuery data viewer + job user; publisher on `remediation-requests` |
| `secmon-remediation` | Execute predefined fixes | Custom role with `setIamPolicy` **only** on buckets `secmon-remtest-*` (IAM condition) |
| `secmon-deployer` | Cloud Build identity | push to the `secmon` repository, read build sources, write build logs |
| `secmon-eventarc`, `secmon-push`, `secmon-scheduler`, `secmon-dashboard` | Invoke one service each | `run.invoker` on ingestion / analyzer + remediation / analyzer / API |

The project **Owner** role is never used by the application.

## 8. Local development mode

`docker compose up` runs the four backend services, the dashboard, and the Pub/Sub and
Firestore emulators. The synthetic event generator (Phase 3) publishes
`NormalizedSecurityEvent`s with `source=SYNTHETIC`. These pass through **the same** rule
and scoring code as real events, which makes experiments repeatable without changing
real IAM settings.

## 9. Cost posture

Everything is serverless and scales to zero: Cloud Run, Pub/Sub, Firestore, and BigQuery
with partition expiration. There are no VMs, Kubernetes, Kafka, NAT gateways or load
balancers. Data Access audit logs are not enabled by default because of their volume and
cost. Observed lab cost: USD 0.92 before credits over 53 days
(`experiments/results/billing/cost_summary.json`, report section on RQ4). The analyzer's
instance cap (10) bounds the cost of an event burst.
