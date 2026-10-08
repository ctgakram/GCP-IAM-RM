# Phase 3 analyzer pipeline verification (2026-10-08)

**Data status: OBSERVED.** Values come from the analyzer's structured logs, BigQuery,
Firestore and the dead-letter subscription in the lab project `mcs-capstone-511004`.

## Purpose

To verify the Pub/Sub → analyzer stage under realistic conditions: normal processing,
duplicate delivery, poison messages and a real end-to-end change. This is a functional
verification. It is **not** a performance experiment (that's Phase 10).

## Procedure

Run by Claude Code with the project owner's approval. Times are UTC. Test messages were
published at 09:37:55–09:38:00.

1. Published the 7 synthetic scenarios (`source=SYNTHETIC`) to `security-events` using
   `scripts/generate_test_events.py --scenario all --publish`.
2. Published one `editor_grant` event **twice**, with the same `event_id`, using `--duplicate`.
3. Published one malformed message using `--invalid`.
4. Created and deleted the temporary service account `secmon-p3-test`. This was a real
   Admin Activity event, which went through ingestion.
5. After the analyzer was redeployed (a logging change), published one more synthetic
   event (`external_principal`).

## Results

| Check | Observed |
|---|---|
| Synthetic events processed | 7 of 7, plus 1 more after the redeploy |
| Duplicate pair | Both copies arrived together. The second got **409 (in progress)**, was redelivered as attempt 2, and was acknowledged as **duplicate**. Processed once. |
| Malformed message | Rejected (400) on 5 deliveries at 09:38:04, :17, :30, :50 and 09:39:12, then **dead-lettered**. The dead-letter message carries `CloudPubSubDeadLetterSourceDeliveryCount=5`. |
| Real audit event (step 4) | Processed. Audit-log timestamp → ingestion 8.89 s; Pub/Sub publish → analyzer 0.71 s; **end to end 9.82 s** |
| BigQuery `events` rows (steps 1–4) | 9 rows, 9 distinct `event_id`s (5 `SetIamPolicy`, 2 `storage.setIamPermissions`, 1 `CreateServiceAccountKey` (synthetic), 1 `CreateServiceAccount` (real)) |
| Firestore `processed_events` | 9 documents, all `DONE`, each with `expire_at` = claim time + 30 days (TTL policy active) |

Latency per processed event: [analyzer_latency.csv](analyzer_latency.csv) (n = 10).

## Interpretation and caveats

- **Synthetic events show about 6.9 s Pub/Sub → analyzer latency.** They were the first
  requests to a freshly created analyzer service, which was scaling up from zero
  instances (a cold start). The real event a few seconds later took 0.71 s on a warm
  instance. Cold starts are a known cost of scale-to-zero, and they will be measured
  explicitly in Phase 10.
- **Synthetic events have `ingestion_latency_ms = 0`.** They are published straight to
  Pub/Sub, so `event_time = receive_time` by construction. They test the analyzer path,
  not audit-log delivery.
- **The end-to-end figure for a real event is n = 1.** It is reported only to show that
  the measurement works. RQ1 needs a proper sample (Experiments 1–3).
- **Dead-lettering is best-effort.** Pub/Sub documents the attempt count as approximate.
  Here it was exact (5).

Regenerate the CSV with `scripts/export_latency.py`. Its docstring has the steps; use
`--since 2026-10-08T09:37:50Z`.
