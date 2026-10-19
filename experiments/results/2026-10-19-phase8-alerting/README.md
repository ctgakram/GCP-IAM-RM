# Phase 8 alerting verification (2026-10-19)

**Data status: OBSERVED** in the lab project `mcs-capstone-511004`. Run by Claude Code with
the project owner's approval. Times are UTC. No Slack or email channel was configured, so the
alert used the **log channel**: delivery is recorded and timed, but not sent outside GCP.

## Procedure

| Client time | Action |
|---|---|
| 16:20:27 | Created empty bucket `mcs-capstone-511004-secmon-public-test` (same name as in Phase 6) |
| 16:20:42 | Granted `allUsers` → `roles/storage.objectViewer` |
| 16:21:38 | Removed the binding |
| 16:22:05 | Deleted the bucket |

## Observed timeline (service logs)

| Time | Service | What happened |
|---|---|---|
| 16:20:47 | (audit log) | `storage.setIamPermissions` recorded (`event_time`) |
| 16:21:23.7 / 16:21:25.2 | ingestion | the **same** audit event delivered **twice** by Eventarc (ingestion latency 36.1 s / 37.7 s) |
| 16:21:24.4 | analyzer | 409 for the concurrent duplicate (in-progress claim). Pub/Sub redelivered it, and it was then acknowledged as a duplicate |
| 16:21:29.7 | analyzer | STORAGE-001 matched |
| 16:21:30.7 | analyzer | finding **REOPENED** (resolved in Phase 6; same bucket name) |
| 16:21:31.3 | analyzer | **alert sent**: `[SecMon HIGH] Bucket publicly accessible` (log channel) |
| 16:21:31.8 | analyzer | event processed; end to end 42.3 s, Pub/Sub → analyzer 3.7 s (new revision cold start) |
| 16:21:49.1 | analyzer | removal processed (ingestion latency 3.7 s); finding **RESOLVED**; no alert (resolutions don't alert) |

## Results

- **Exactly one alert** for the change, despite Eventarc delivering it twice. Shown by the
  analyzer's 409 and duplicate handling, and by the per-(event, channel) alert claim.
- **Alert latency** (audit-log `event_time` → `sent_at`): **43.6 s** (n = 1).
  - about 37.7 s audit log → ingestion (Google-managed delivery)
  - 3.7 s Pub/Sub → analyzer (cold start)
  - about 1.6 s rules → finding → alert
- **The same delivery path varies widely:** the removal one minute later reached ingestion in
  3.7 s. Single samples aren't representative; Experiments 1–3 measure the distribution.
- The alert is recorded in Firestore `alerts` (shown on the finding timeline) and BigQuery
  `alert_history` (Analytics → "event → alert sent").

## Caveats

- n = 1. This is a functional verification, not the alert-latency experiment.
- Log-channel delivery is effectively instant. Real Slack/email delivery adds network time;
  measure it again once a channel is configured.
