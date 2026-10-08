# Architecture

> Status: Phase 0 design. Components marked *(planned)* are not implemented yet.
> GCP event types, IAM roles and API behaviour are verified against current official
> Google Cloud documentation in the phase that implements them.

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
    AN->>AL: alert if severity >= threshold (grouped)
    AN->>REM: request if policy + allowlist permit
    REM->>REM: DRY RUN by default / execute when enabled + approved
    REM->>GCP: predefined action, then re-read state
    REM->>DB: remediation record (before/after, actor, result)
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

| Boundary crossing | Threat | Planned control |
|---|---|---|
| Eventarc → Ingestion | Spoofed / forged events | Cloud Run requires IAM authentication; only the Eventarc trigger identity may invoke; strict schema validation |
| Pub/Sub → Analyzer | Replay / duplicates | Authenticated push; event-ID dedup; idempotent finding upsert |
| Analyzer → Remediation | Event-driven arbitrary IAM change | Fixed action catalogue, allowlist, score + environment policy, dry-run default |
| User → API | Unauthorized access / approval | GCP-supported auth (choice made in Phase 7/11), admin vs read-only roles |
| Any → logs | Secret / PII leakage | Structured logs with secret redaction; summarized payloads |

The full analysis is in `threat-model.md` (Phase 11).

## 7. Service identities (least privilege)

| Identity | Purpose | Permission scope (finalized in Phase 1, documented in `iam.md`) |
|---|---|---|
| `secmon-ingestion` | Receive events, publish | Pub/Sub publisher on one topic |
| `secmon-analyzer` | Analyze and persist | Pub/Sub subscriber, Firestore user, BigQuery data editor on one dataset, read-only asset/IAM viewing |
| `secmon-remediation` | Execute predefined fixes | Narrow write permissions **only** for the allowlisted actions |
| `secmon-deployer` | CI/CD deployment | Cloud Run / Artifact Registry deploy rights |
| Eventarc trigger SA | Invoke ingestion | `run.invoker` on ingestion only |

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
cost. Details go in `cost-model.md` (Phase 10/12).
