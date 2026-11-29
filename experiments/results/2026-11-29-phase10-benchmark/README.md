# Phase 10: throughput benchmark (2026-11-29)

Status: **OBSERVED**. Brief section 36: synthetic batches of 100 / 500 / 1,000 / 5,000 / 10,000
events; processing time, throughput, latency distribution, error rate, duplicate handling,
resource use.

## Procedure

- **Workload** (`backend/synthetic/workload.py`): the 11 labelled scenarios in turn; every event
  gets its own principal or resource (`unique`), and 5% of events are published twice, the copy
  immediately after the original. A `repeat` batch sends 1,000 events that all hit the same 14
  findings (worst-case document contention). Unit tests check that a uniquified event matches
  the same rules and gets the same score as its base scenario.
- **Lab** (`scripts/benchmark_lab.py`): each batch is published in one burst to `security-events`
  and processed by the deployed analyzer (Cloud Run: max 3 instances, concurrency 80, 1 vCPU,
  512 MiB), with a 4 min pause between batches. The audit-log → Eventarc → ingestion leg is
  **not** included (measured in Phase 12). Events are synthetic: no alerts, no remediation.
- **Local** (`scripts/benchmark_local.py`): the same batches through the analyzer's real HTTP
  endpoint in process (FastAPI TestClient, in-memory stores, no network), 3 repetitions, one
  worker, Windows power throttling disabled for the process (see below).
- **Analysis** (`scripts/analyze_phase10.py`): latency = BigQuery `processed_at` − `event_time`
  (= publish time, laptop clock; offset to time.google.com measured at −0.55 s); response codes
  from Cloud Run request logs; instances, CPU, memory, backlog, dead letters and Firestore
  operations from Cloud Monitoring. Percentiles are nearest-rank.

## Lab results

| Events | Processed | Drain s | Events/s | p50 s | p95 s | HTTP 200 | 409 | 429 | 500 | Dead-lettered | Instances | CPU p99 | Mem p99 | FS writes/event |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 100 | 100 | 26 | 3.9 | 19.5 | 24.8 | 105 | 4 | 0 | 0 | 0 | 3 | 40% | 65% | 4.26 |
| 500 | 500 | 11 | 44.2 | 7.2 | 10.4 | 525 | 18 | 0 | 0 | 0 | 3 | 11% | 67% | 4.27 |
| 1,000 | 1,000 | 19 | 52.7 | 9.2 | 16.6 | 1,050 | 26 | 0 | 0 | 0 | 3 | 26% | 67% | 4.27 |
| 5,000 | 5,000 | 163 | 30.8 | 78.5 | 135.0 | 5,250 | 26 | 325 | 2,770 | 0 | 3 | 68% | 76% | 4.27 |
| 10,000 | 9,971 (+29 replayed) | 229 | 43.6 | 110.4 | 207.5 | 10,536 | 9 | 12,342 | 0 | 36 | 3 | 69% | 42% | 4.26 |
| 1,000 repeat | 1,000 | 47 | 21.3 | 31.3 | 43.9 | 1,050 | 29 | 0 | 363 | 0 | 2 | 86% | 41% | 4.65 |

- Up to 1,000 events: every event processed exactly once, no failed requests. The 100-event
  batch is slow because it starts from zero instances and Pub/Sub ramps up its push rate.
- 5,000: Cloud Run aborted 2,770 requests ("The request was aborted after waiting too long for an
  available instance", HTTP 500, no application log) and returned 325 × 429; retries processed
  every event exactly once.
- 10,000: 12,342 × 429. 36 messages (Cloud Monitoring; 33 retrieved by pull) exhausted the 5
  delivery attempts and were dead-lettered: **29 events (0.29%) not processed** by the pipeline,
  plus 4 duplicate copies whose original succeeded. All 29 were found in
  `security-events-dead-letter-inspect` and processed after
  `scripts/replay_dead_letters.py --prefix syn-bench-11290941u10000- --yes`
  (`lab/replay.json`); they are excluded from that batch's latency and throughput.
- Repeat batch: 363 × HTTP 500 from the application, "Failed to commit transaction in 5
  attempts" (Firestore contention on the same finding documents); retries processed every event.
- Duplicates: 409 while the first copy was in progress, then acknowledged; BigQuery has exactly
  one `events` row per event in every batch.

## Local results (median of 3 repetitions, range in brackets)

| Events | Events/s | p50 ms | p95 ms | p99 ms | CPU ms/msg | Errors | Duplicates acked | Findings |
|---|---|---|---|---|---|---|---|---|
| 100 | 205.9 (175.9–215.6) | 4.35 | 6.05 | 6.57 | 5.35 | 0 | 15/15 | 126 |
| 500 | 193.7 (183.4–202.3) | 4.47 | 8.02 | 11.7 | 4.73 | 0 | 75/75 | 636 |
| 1,000 | 202.1 (88.4–203.2) | 4.41 | 10.59 | 11.47 | 4.9 | 0 | 150/150 | 1,273 |
| 5,000 | 154.8 (143.4–203.0) | 4.87 | 10.98 | 12.82 | 6.29 | 0 | 750/750 | 6,364 |
| 10,000 | 149.4 (148.3–153.7) | 4.77 | 11.89 | 13.86 | 6.44 | 0 | 1500/1500 | 12,726 |

## Measurement notes

- **BigQuery visibility lag**: 114 of 1,000 rows of one batch were not visible to queries after
  20 min, although all were processed within 19 s. The run-time completion check therefore timed
  out; final numbers are recomputed from BigQuery afterwards.
- **Cloud Monitoring request_count under-reported** (repeat batch: 576 vs 1,050 HTTP 200 in the
  request logs), so response codes come from the request logs. Monitoring gauges (backlog) are
  sampled once per minute and can miss short peaks (e.g. backlog 0 for the 5,000 batch).
- **Windows power throttling**: without it disabled, the local run slowed ~2.4× after a few
  seconds (every function uniformly; the process moved to efficiency cores). A 30 s rest did
  not help; disabling throttling + high priority did. The first local run was discarded.
- A one-hour gap between batches 3 and 4 (laptop asleep); batches are independent.

## Cleanup (done, verified)

`benchmark_lab.py cleanup --yes` deleted 21,139 findings, 9,059 assets and 17,600 dedup records
(47,798 documents). Firestore afterwards: 36 findings (as before Phase 10), 42 assets. BigQuery
rows are kept as evidence (`syn-bench-*`, `synthetic=true`).

## Limits

One small lab project and one deployment size; synthetic events; ingestion leg excluded; laptop
in-process numbers exclude network and database latency. No claim of enterprise scalability.
