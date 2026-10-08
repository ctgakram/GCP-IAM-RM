# Phase 2 ingestion smoke test (2026-10-08)

**Data status: OBSERVED.** Values come from the ingestion service's own logs in the lab
project `mcs-capstone-511004` (us-central1). Nothing here is estimated or assumed.

## Purpose

To verify that real IAM and configuration changes travel through
Cloud Audit Logs → Eventarc → Cloud Run ingestion → Pub/Sub without manual
intervention, and to take a first look at ingestion latency.

**This is a functional smoke test, not Experiment 1.** The sample is tiny (n = 9). It
includes one cold start, and it covers ingestion only, not detection.

## Procedure

Run by Claude Code with the project owner's approval. Times are UTC.

| Step | Change | Audit-log method |
|---|---|---|
| 1 | Create service account `secmon-p2-test` | `google.iam.admin.v1.CreateServiceAccount` |
| 2 | Grant it `roles/browser` on the project | `SetIamPolicy` (cloudresourcemanager) |
| 3 | Grant it `roles/storage.legacyBucketReader` on the build bucket | `storage.setIamPermissions` |
| 4 | Add label `secmon-test=p2` to the build bucket | `storage.buckets.update` |
| 5 | Grant it `roles/iam.serviceAccountViewer` on itself | `google.iam.admin.v1.SetIAMPolicy` |
| 6–9 | Revert steps 2–4 and delete the account | (steps 6–8 produce events; account deletion is not monitored) |
| 10 | Create and delete the account again, to inspect one message in Pub/Sub | `google.iam.admin.v1.CreateServiceAccount` |

## Results

- **Delivery:** 9 of 9 expected events were published to `security-events`. None was
  rejected or ignored, and the service logged no warnings or errors.
- **Trigger coverage:** 5 of the 6 configured triggers fired at least once. The
  `CreateServiceAccountKey` trigger wasn't exercised, because creating a key produces real
  credentials; it's covered in the SA-001/SA-002 experiments.
- **Ingestion latency** (audit-log `timestamp` → ingestion `receive_time`), n = 9:
  min 2.69 s, median 5.76 s, mean 5.75 s, max 9.49 s. The maximum is the first event
  after deployment, which included a Cloud Run cold start.

Raw data: [ingestion_latency.csv](ingestion_latency.csv)

## Caveats

- The latency is dominated by Cloud Audit Logs → Eventarc delivery, which Google manages.
  Ingestion's own processing time is not separated out here.
- Clock source: `event_time` is Google's audit-log timestamp, and `receive_time` is the
  Cloud Run container clock. Both are Google-managed, but the clocks are not
  guaranteed to be identical.
- Regenerate the CSV with `scripts/export_latency.py` (it replaced the earlier `export_ingestion_latency.py`). Its docstring has the
  steps.
