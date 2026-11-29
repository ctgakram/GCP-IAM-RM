# Phase 12 research experiments (lab, 2026-11-28/29)

**Data status:** Experiments 1–5 and 7 are **OBSERVED** in the lab project
`mcs-capstone-511004`. The refinement evaluation is **COMPUTED** (model outputs on
labelled synthetic inputs). The H1 periodic baseline is **MODELLED** from **observed** scan
durations. Every change was approved by the project owner beforehand and reverted by the
scripts. All test resources were deleted afterwards (verified).

## Procedure

| Exp. | Change (test resource, reused across runs) | Runs | Script |
|---|---|---|---|
| 1 | `roles/owner` on the project → test SA `secmon-exp-sa` (no keys), then removed | 20 | `experiment_detection.py exp1` |
| 2 | `roles/editor`, same | 20 | `exp2` |
| 3 | `allUsers` objectViewer on empty bucket `secmon-exp3-511004`, then removed | 20 (19 ok) | `exp3` |
| 4 | user-managed key created on the test SA, deleted at once (key file never kept) | 5 | `exp4` |
| 5 | empty buckets labelled `environment=development` / `production`, `sensitivity=high`, made public, then reverted | 5 pairs | `exp5` |
| 7 | remediation test bucket `secmon-remtest-511004-phase12` made public; proposal → dry run → API approval → execution → verification. Execution switched **on** only for this batch, then **off** again (verified on all four services) | 10 | `experiment_remediation.py --bucket … --keep-bucket` |

Latencies use **server-side timestamps only**: audit-log `event_time`, ingestion `receive_time`,
analyzer `processed_at` (BigQuery `events`), finding transition `recorded_at`
(`findings_history`), alert `sent_at` (`alert_history`), and the remediation record. The join
is by the event ID that each run recorded (`scripts/analyze_phase12.py`).

The single failed run (Exp. 3, run 13) failed at its first step (bucket lookup) because the
laptop lost DNS. No change was made in that run. The batch resumed about 10 h later.

## Results

**Detection latency, event → finding recorded (all real detections, n = 74):** min 1.58 s,
median 4.76 s, mean 5.57 s, p95 12.16 s, max 21.94 s. Per experiment: `latency_summary.csv`.
Resolution after the revert followed the same pattern (median 5–6.5 s per experiment).

**Scores observed on real resources** (`scores.csv`; context-aware vs baseline):

| Exp. | Rule | ctx-1.0 | Baseline |
|---|---|---|---|
| 1 Owner → internal SA | IAM-001 | 70.0 HIGH | 65 HIGH |
| 2 Editor → internal SA | IAM-002 | 65.5 HIGH | 65 HIGH |
| 3 public bucket (default medium sensitivity) | STORAGE-001 | 59.5 HIGH | 65 HIGH |
| 4 unexpected SA key | SA-002 | 61.5 HIGH | 40 MEDIUM |
| 5 public bucket, development | STORAGE-001 | 59.5 HIGH | 65 HIGH |
| 5 public bucket, production | STORAGE-001 | 69.5 HIGH | 65 HIGH |

Scores were identical in every repetition (the model is deterministic).

**Alerts** (`alerts.csv`): 74 alert decisions for the experiment events. 9 were SENT by email
(one per finding and channel), and 65 were SUPPRESSED by the 6-hour cooldown, as designed.
Alert latency event → sent (n = 9): min 1.87 s, median 5.63 s, mean 7.66 s, max 22.85 s.

**Reliability** (log counts for the window 2026-11-28 15:27 – 2026-11-29 02:53 UTC,
`logs_counts.json`): 141 events published by ingestion and 141 processed by the analyzer.
0 failures, 0 rejected, 0 duplicates acknowledged, 0 redeliveries. 11 hourly scans completed.
All 143 experiment event IDs are in BigQuery exactly once.

**H1 baseline** (`h1_baseline.csv`): 720 scheduled scans over 30 days took median 20.25 s,
p95 42.56 s (Cloud Run request logs, `scan_requests.csv`). With a 60-minute interval, a change
at a random time is found on average after 1,823 s (p95 3,463 s). The event-driven path
measured median 4.76 s, p95 12.16 s.

**Experiment 7** (`remediation_summary.csv`, n = 10, all VERIFIED):

| Step | Median (s) | p95 / max (s) |
|---|---|---|
| Detection (event → proposal) | 6.26 | 21.47 |
| Dry run | 0.23 | 9.07 |
| Approval (scripted, immediate) | 2.41 | 9.79 |
| Execution | 1.39 | 4.97 |
| Verification | 0.84 | 0.89 |
| **Event → verified secure state** | **11.52** | **46.19** |

**ctx-1.0 refinements for STORAGE-002** (`refinement_summary.json`, computed): all three
candidates move the sensitive public bucket to CRITICAL. R-c (CRITICAL floor) changes nothing
else, but it ignores context (the same finding in development would also score 90). R-a
(data-exposure override) changes only the STORAGE-001 finding on the same sensitive bucket
(+19.5), which keeps the two findings for one grant consistent. R-b changes two findings.
Exp. 5/6 behaviour is kept by all three. ctx-1.0 remains deployed; adopting a refinement is a
team decision (would be `ctx-1.1`).

## Cost (RQ4)

Source: Cloud Billing report export by the project owner, grouped by project
(`../billing/`, analysed with `scripts/analyze_cost.py` → `../billing/cost_summary.json`).
The lab period was 2026-10-08 to 2026-11-29 (53 days, all phases).

| Quantity | Value | Type |
|---|---|---|
| Usage cost before credits | USD 0.92 | observed |
| Credits | USD -0.92 | observed |
| Net charge | USD 0.000038 (shows as 0.00) | observed |
| Distinct events / findings | 282 / 36 (22 real) | observed (BigQuery) |
| Per month, before credits | USD 0.53 | derived |
| Per 1,000 events, before credits | USD 3.26 | derived |
| Per finding, before credits | USD 0.026 | derived |

The derived figures are period averages. The cost is mostly fixed (hourly scan, storage), so
per-event figures are upper bounds on the marginal cost. The project-level export can't
attribute cost to services, and the last day of billing data may be incomplete.

## Caveats

- One lab project, test principals that are internal service accounts, and empty buckets.
  Latencies are dominated by Google-managed audit-log delivery and vary over time.
- Experiment 7's approval was scripted and immediate, so the total shows the machine path plus
  a near-zero human delay. A real approver adds their reaction time.
- No manual-response baseline was measured for H3 (see the report).
- `exp4`: all five keys map to one SA-002 finding (per service account). Deleting the key does
  not resolve it yet (known gap), so the finding was set to SUPPRESSED with a note.
