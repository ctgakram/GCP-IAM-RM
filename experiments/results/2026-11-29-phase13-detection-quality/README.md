# Detection quality on real lab events (2026-11-29)

Status: **OBSERVED** (the analyzer's `matched_rules` for the real Phase 12 lab events, read
from BigQuery `security_monitor.events`); ground truth **by experiment design**: what each
change should trigger under the rule definitions in `docs/security-rules.md`.

```powershell
backend\.venv\Scripts\python.exe scripts\analyze_detection_quality.py `
  --runs experiments\results\2026-11-28-phase12-experiments\latency_runs.csv `
  --out experiments\results\2026-11-29-phase13-detection-quality
```

| Experiment | Change | Expected rules | Events |
|---|---|---|---|
| exp1 | Owner → test service account | IAM-001 | 20 + 20 reverts |
| exp2 | Editor → test service account | IAM-002 | 20 + 20 reverts |
| exp3 | `allUsers` on an unlabelled empty bucket | STORAGE-001 | 19 + 19 reverts |
| exp4 | user-managed key on the test service account | SA-002 | 5 (no revert event recorded) |
| exp5 | `allUsers` on buckets labelled `sensitivity=high` (development, production) | STORAGE-001, STORAGE-002 | 10 + 10 reverts |
| every revert | binding removed | none | – |

**Result:** 143 of 143 events classified correctly; TP 84, FP 0, FN 0; 69 reverts with no
match. Per rule: `lab_detection_by_rule.csv`; per event: `lab_detection_events.csv`.

**Caveat:** the authors wrote the rules and the expected sets, and only five of the ten rules
were exercised with real events (IAM-003/004/005, SA-001 and NET-001 were not), so this
shows correct behaviour on real telemetry, not accuracy on unseen kinds of change.
