# Phase 6 finding persistence and lifecycle (2026-10-08)

**Data status: OBSERVED** in the lab project `mcs-capstone-511004`. Run by Claude Code with
the project owner's approval. Times are UTC.

## 1. Scheduled current-state scan

- Cloud Scheduler job `secmon-inventory-scan` (hourly, `0 * * * *`) → analyzer `POST /scan`,
  authenticated with an OIDC token as `secmon-scheduler`.
- The first manual runs (`gcloud scheduler jobs run`) were accepted but executed about 4 minutes
  later. The Cloud Scheduler API had just been enabled, a similar first-use delay to Eventarc's
  in Phase 2.
- Attempt at 15:39:09 → HTTP 200. The analyzer logged `inventory scan complete` with
  13 snapshots processed and 0 duplicates. That's expected after the inventory epoch was
  bumped to 2.

**Real findings created by the scan** (all `detection_source = ASSET_INVENTORY`):

| Rule | Context score | Baseline | Subject |
|---|---|---|---|
| IAM-001 | 83.5 CRITICAL | 65 HIGH | `user:akramul.net@gmail.com` holds Owner |
| IAM-004 | 83.5 CRITICAL | 65 HIGH | same; external by the internal identity list |
| NET-001 | 79.5 CRITICAL | 65 HIGH | `default-allow-ssh` (tcp:22 from 0.0.0.0/0) |
| NET-001 | 79.5 CRITICAL | 65 HIGH | `default-allow-rdp` (tcp:3389 from 0.0.0.0/0) |
| IAM-002 | 63.5 HIGH | 65 HIGH | default compute service account holds Editor |

## 2. Real finding lifecycle (STORAGE-001)

| Client action | Audit-log time | Finding status | Caused by |
|---|---|---|---|
| 15:41:27 grant `allUsers` objectViewer on empty test bucket | 15:41:31.18 | **OPEN** (detected) | `al-5d4dd64e…` |
| 15:42:11 remove the binding | 15:42:15.26 | **RESOLVED** (binding removed) | `al-b5122303…` |
| 15:42:55 grant again | 15:42:59.18 | **REOPENED** (observed again) | `al-f57d1b50…` |
| 15:43:39 remove again | 15:43:42.81 | **RESOLVED** | `al-4545b01d…` |
| 15:44:12 bucket deleted | – | – | – |

Final finding: `occurrence_count = 2`, `first_seen = 15:41:31.18`, `resolved_at = 15:43:42.81`.
All four transitions were appended to BigQuery `findings_history`, which recorded them 5–16 s
after the audit-log time.

Time to resolution as recorded by the system: 44.1 s (first exposure) and 43.6 s (second).
Here that is simply the scripted waiting time. It shows that the timestamps needed for RQ3
are captured, not a remediation result.

## 3. Synthetic findings

The 11 scenarios published after deployment produced 14 findings (one per rule match), all
`synthetic = true` and all OPEN. They live in the same collection as real findings and are
separated by the `synthetic` flag (brief §56).

## Caveats

- The audit-log timestamp, not the client clock, is used for `first_seen` / `resolved_at`.
  The two differ by about 4 s here.
- Auto-resolution covers removed bindings, firewall fixes/deletions and full-policy snapshots.
  Deleted service-account keys aren't covered yet (no trigger on `DeleteServiceAccountKey`).
