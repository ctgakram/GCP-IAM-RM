# Phase 4 rule verification (2026-10-08)

**Data status: OBSERVED** in the lab project `mcs-capstone-511004`, unless marked otherwise.
Run by Claude Code with the project owner's approval. Times are UTC.

## 1. Synthetic scenarios through the deployed pipeline

The 11 labelled scenarios (`backend/synthetic/scenarios.py`, ground truth in `EXPECTED_RULES`)
were published to Pub/Sub at 10:19:25. The analyzer's results were then read back from BigQuery
with `scripts/evaluate_detection.py`.

| Result | Value |
|---|---|
| Scenarios fully correct | 11 / 11 |
| TP / FP / FN | 14 / 0 / 0 |
| Precision / recall | 1.0 / 1.0 |
| Negative control (`benign_bucket_reader`) | no rule fired |

Raw data: [synthetic/detection_events.csv](synthetic/detection_events.csv),
[synthetic/detection_by_rule.csv](synthetic/detection_by_rule.csv).

**Caveat:** the scenarios and their labels were written together with the rules. This shows
that the *deployed* pipeline behaves exactly as specified. It is **not** independent evidence
of real-world accuracy, because the scenarios can't contain cases the authors didn't
anticipate. The independent evaluation comes in Experiments 1–7 (Phase 12).

## 2. Real public bucket (STORAGE-001)

| Time | Action |
|---|---|
| 10:32:01 | Created empty bucket `mcs-capstone-511004-secmon-public-test` (public access prevention: `inherited`) |
| 10:32:15 | Granted `allUsers` → `roles/storage.objectViewer` |
| 10:32:30 | **Analyzer: STORAGE-001, HIGH**, principal `allUsers`, sensitivity `low` (name pattern `*-test`); end-to-end latency 11.1 s from the audit-log timestamp |
| 10:33:04 | Removed the binding. The event was processed with no match (removals are not violations). |
| 10:33:07 | Bucket deleted |

No warnings were logged, so the live bucket lookup (labels, public access prevention, IAM
policy) through the `secmonBucketMetadataReader` custom role succeeded.

## 3. Audit-log blind spot when the Compute Engine API is enabled

The Compute Engine API was enabled at 10:20:45 (Terraform, `feature_flags.compute_api_enabled`).
Google then created:

| Resource | Risk |
|---|---|
| `default-allow-ssh`: INGRESS 0.0.0.0/0 tcp:22 | NET-001 (CIS 3.6) |
| `default-allow-rdp`: INGRESS 0.0.0.0/0 tcp:3389 | NET-001 (CIS 3.7) |
| `default-allow-icmp` (0.0.0.0/0 icmp), `default-allow-internal` (10.128.0.0/9) | not forbidden by policy |
| `416553306514-compute@developer.gserviceaccount.com` with `roles/editor` on the project | IAM-002 |

**No audit-log entry of any type** (Admin Activity, System Event, Data Access) for these
creations appeared in the project's logs. This was checked at about 3 and about 5 minutes,
with a 30-minute look-back. **Event-driven detection based on Cloud Audit Logs therefore can't
see provider-created defaults.**

This is an observation from a single API enablement in one project without an organization.
It wasn't tested whether organization policies change it.

## 4. Current-state scan closes the blind spot

`scripts/scan_current_state.py --publish` reads Cloud Asset Inventory and sends each IAM
policy, firewall rule and service-account key through the same pipeline as
`source=ASSET_INVENTORY` events.

| Scan | Events | Analyzer outcome | Detections |
|---|---|---|---|
| 10:33:37 | 14 | 14 processed | NET-001 × 2 (default SSH/RDP), IAM-002 (compute SA Editor), IAM-001 + IAM-004 (Owner `akramul.net@gmail.com`, not on the internal list) |
| about 1 min later, state unchanged | 13 | **13 acknowledged as duplicates** | none (no re-reporting) |

The first scan's 14th event was the policy of the just-deleted test bucket; Cloud Asset
Inventory had not yet removed it. That is an observed inventory lag of about 1 minute.

## Interpretation for the research questions

- **RQ1 (latency):** real-change detection latency was 11.1 s (n = 1 here). The proper sample
  comes in Experiments 1–3.
- **Coverage (new finding):** audit-log events and inventory snapshots complement each other.
  Events give near-real-time detection of changes people make. Snapshots catch state that
  never generates an event (provider defaults, and pre-existing state such as key age).
  Without a periodic scan the event-driven system has a structural false-negative class. A
  scheduled scan is planned (Phase 6/10), and its interval becomes an experimental variable.
