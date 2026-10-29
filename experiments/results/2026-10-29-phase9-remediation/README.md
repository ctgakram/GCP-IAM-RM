# Phase 9 – Experiment 7: controlled remediation (lab, 2026-10-29)

Scenario (brief §33, §55): a deliberately created test bucket is made public
(`allUsers` → `roles/storage.objectViewer`). The system detects it, proposes a remediation,
dry-runs it, waits for admin approval, and then either records BLOCKED (execution off) or
executes, verifies and closes the finding.

Script: `scripts/experiment_remediation.py`. Every timestamp comes from the Firestore
remediation record and finding. The JSON files hold the full records: policy checks,
original/intended/resulting state and audit trail.

| Run | File | Mode switches | Outcome | Bucket public afterwards (before cleanup) |
|---|---|---|---|---|
| Dry run | `dry-run-035034.json` | `REMEDIATION_ENABLED=false`, `DRY_RUN=true` | **BLOCKED**: "approved, but execution is switched off … no change made" | yes (as expected; the script removed the grant during cleanup) |
| Execute | `execute-161428.json` | `REMEDIATION_ENABLED=true`, `DRY_RUN=false` | **VERIFIED**; finding REMEDIATED → **RESOLVED** | no: removed by `secmon-remediation` (audit log: REMOVE allUsers objectViewer) |

## Latency (seconds)

| Step | Dry run | Execute |
|---|---|---|
| Detection: event → proposal (finding created, policy passed) | 7.84 | 23.57 |
| Proposal → dry run complete (AWAITING_APPROVAL) | 0.29 | 8.65 |
| Approval → action executed | — | 7.38 |
| Executed → verified secure state | — | 1.85 |
| **Event → verified secure state** (includes human approval, ~7 s here) | — | **48.62** |
| Verified → finding RESOLVED | — | −0.51 ¹ |

¹ `resolved_at` is the audit-log timestamp of the fix (16:14:18.09). The audit-log pipeline
processed it within about 5 s, before the experiment's next poll. That event timestamp is a
few hundred milliseconds earlier than the service's verification read (16:14:18.61), so the
difference is negative.

The detection times (7.8 s and 23.6 s) are dominated by audit-log delivery through Eventarc,
consistent with Phase 2 (median 5.8 s, with a long tail). The 8.65 s dry run in the execute
run includes a remediation-service cold start. Approval → executed (7.4 s) is mostly the
laptop API's first Pub/Sub publish plus the push delivery.

n = 1 per mode. This shows the workflow works end to end; it is not a latency distribution.
Phase 12 repeats it for statistics.

## Safety checks observed

- Both proposals passed all eight policy checks (rule allowlisted, remediation supported,
  finding open, not synthetic, score ≥ 50, environment, target parameters, resource
  allowlisted). The live label was checked again at dry run and at execution.
- Only `allUsers` was removed from the one role; no other binding was touched
  (`original_state` / `resulting_state`).
- BigQuery `remediation_history`: rows AWAITING_APPROVAL → BLOCKED (dry run) and
  AWAITING_APPROVAL → VERIFIED (execute), each with `approved_by`.
- One extra record (`rem-aec6b41b…`) comes from a first attempt where the script crashed
  after the dry run. It was rejected through the API with a note, so it remains in the
  audit trail.
- Execution was switched off again right after the execute run (verified on the service:
  `REMEDIATION_ENABLED=false`, `DRY_RUN=true`).
