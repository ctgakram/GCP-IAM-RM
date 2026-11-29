# Limitations

This document states plainly what the project does **not** show. It follows the items the brief
asks for (section 45) and matches Chapter 9 of the report. Evidence for each item is linked
where it exists.

## GCP-specific nature

The platform uses GCP services and data formats throughout:

- Cloud Audit Logs, Eventarc, Pub/Sub, Cloud Run, Cloud Asset Inventory, Firestore and
  BigQuery;
- GCP IAM semantics: roles, members, `allUsers`, service-account keys and IAM conditions.

Neither the rules nor the context model carry over to AWS or Azure without being rewritten.
The normalized event model (`backend/models/events.py`) is the only part designed to be
provider-neutral.

## Limited rule coverage

Ten rules cover IAM, service accounts, storage and firewalls
([security-rules.md](security-rules.md)). Security Command Center and CSPM products cover
hundreds of misconfiguration types. Gaps:

- No organisation or folder scope.
- Few services are covered.
- No behavioural detection (first-time actor, unusual time).
- Only Admin Activity audit logs are used; Data Access logs are off.
- Deleting a service-account key does not yet resolve its SA-001/SA-002 finding automatically.

## Laboratory environment

- **One small project.** A single project with no organisation node, treated as production by
  team decision.
- **Test resources, not real data.** Test principals were internal service accounts without
  keys, and test buckets were empty.
- **Exp. 6 is computed, not observed.** Granting Owner to a real external user requires an
  invitation, so Experiment 6 (compound exposure) is computed only.
- **SA-001 is synthetic.** An old key cannot be produced without backdating.
- **Provider defaults are invisible to audit logs.** Some provider-created defaults emit no
  audit log. Examples are the default firewall rules and the default compute service account's
  Editor role. Only the hourly inventory scan sees them
  ([phase 4 results](../experiments/results/2026-10-08-phase4-rules/README.md)).
- **Cloud dashboard sign-in not verified.** The dashboard was deployed behind IAP, but sign-in
  through IAP was never verified end to end. The evaluation used the dashboard running locally
  against live data.

## Sample size

| Experiment | Runs |
|---|---|
| 1–3 (detection) | 20 each; Exp. 3 had 19 valid runs |
| 4 (SA key) | 5 |
| 5 (context pairs) | 5 pairs |
| 7 (remediation) | 10 |
| Alert latency | 9 sent e-mails |

Repetitions reused one test resource, so runs are not independent. Statistics are therefore
descriptive (median, p95, max). No significance tests were run, and the tail of audit-log
delivery latency is under-sampled.

## Scoring-weight subjectivity

The `ctx-1.0` weights, scales and asset classifications are expert judgement
(`backend/config/risk_model.yaml`, `asset_classification.yaml`).

- **What the sensitivity analysis shows.** Moving each weight ×0.5 or ×1.5 keeps the ranking
  stable. That shows robustness, not correctness.
- **No ground truth.** There are no ground-truth risk labels and no independent expert ranking.
  "Better prioritisation" therefore means more differentiated, context-consistent ordering.
- **Known weakness.** Read-only public exposure of sensitive data (STORAGE-002) scores below the
  baseline. Refinement R-a fixes this in the computed evaluation, but it was not adopted (D77).
- **Wrong labels mean wrong scores.** Context comes from labels and name patterns. A wrong label
  produces a wrong sensitivity and therefore a wrong score. The explanation shows which source
  was used.

## Lack of production-scale validation

- **Burst throughput is the only load measured.**
  - The benchmark measured bursts of up to 10,000 synthetic events, published directly to
    Pub/Sub.
  - It bypassed audit-log delivery and ingestion.
  - It ran on one deployment size: at most 3 analyzer instances.
- **The capacity fix is not re-measured.** At 10,000 events, 29 events (0.29%) were
  dead-lettered and needed a replay. Phase 11 raised the cap to 10 instances and added scheduled
  replay and an alert (D83), but the 10,000-event burst was not repeated afterwards.
- **No long-term operation.** There was no multi-project or organisation-wide deployment, and
  no operation longer than about two months.
- **Cost covers the lab only.** Cost was observed for the lab workload only: USD 0.92 before
  credits over 53 days. It does not predict organisation-scale cost, and the export gives no
  per-service breakdown.

## Dependency on available GCP telemetry

Detection is only as fast and complete as Google's telemetry:

- Audit-log delivery latency is Google-managed. It was a few seconds in the repeated
  experiments, but more than half a minute in one earlier run.
- Changes that produce no audit-log entry are found only by the periodic scan, so they are
  detected up to an hour later.
- Data Access logs (object reads) are off, so actual data exposure is not observed. Only the
  configuration that allows it is.

## Limitations versus full enterprise security platforms

This is a focused research prototype, not a replacement for Security Command Center, a CSPM
product or a SIEM:

- One remediation action exists: removing a public member from allowlisted test buckets.
  Rollback commands are recorded but not automated.
- Approval needs one admin. A two-person rule is a recommendation
  ([threat-model.md](threat-model.md) §4).
- Remediation is off by default.
- There is no case management, ticketing, multi-tenant access control or compliance reporting.
- No functional or cost comparison with Security Command Center was made, and no superiority is
  claimed.
- Remaining security risks of the platform itself are listed in [threat-model.md](threat-model.md)
  §4. They include broad non-platform roles in the lab project and the in-memory, per-instance
  API rate limit.
- The approval in Experiment 7 was scripted. No human-response baseline was measured, so RQ3
  shows pipeline latency, not an end-to-end operational improvement.
