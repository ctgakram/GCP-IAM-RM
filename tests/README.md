# System-level tests

Unit tests for backend modules live next to the code in `backend/tests/unit/`
and frontend unit tests in `frontend/lib/*.test.ts`. This folder holds tests that
exercise more than one component:

| Folder | Purpose | Added in |
|---|---|---|
| `integration/` | Reserved for cross-service tests. The Phase 3 emulator tests (Pub/Sub → analyzer → Firestore) live in `backend/tests/integration` so they share the backend's imports; run them with `scripts/run_integration_tests.ps1` | Phase 3 ✔ |
| `performance/` | Synthetic batches of 100 / 500 / 1,000 / 5,000 / 10,000 events: `scripts/benchmark_local.py` (in process) and `scripts/benchmark_lab.py` (deployed pipeline), workload in `backend/synthetic/workload.py`; results in `experiments/results/2026-11-29-phase10-benchmark/` | Phase 10 ✔ |
| security | Spec section 41 (unauthorized access, privilege escalation, invalid payloads, replay/duplicates, hostile field content, unauthorized remediation), mapped to `docs/threat-model.md`: `backend/tests/security/test_security.py`; CSRF guard `frontend/lib/proxy-guard.test.ts` | Phase 11 ✔ |
| `scenarios/` | Labelled experiment scenarios (owner_grant, public_bucket, ...) with expected outcomes | Phase 10/12 |

Tests that need a real GCP lab project are marked `@pytest.mark.gcp` and are skipped
unless explicitly selected.
