# System-level tests

Unit tests for backend modules live next to the code in `backend/tests/unit/`
and frontend unit tests in `frontend/lib/*.test.ts`. This folder holds tests that
exercise more than one component:

| Folder | Purpose | Added in |
|---|---|---|
| `integration/` | Pub/Sub -> analyzer -> database, using the local emulators | Phase 3/6 |
| `performance/` | Synthetic batches of 100 / 500 / 1,000 / 5,000 / 10,000 events | Phase 10 |
| `scenarios/` | Labelled experiment scenarios (owner_grant, public_bucket, ...) with expected outcomes | Phase 10/12 |

Tests that need a real GCP lab project are marked `@pytest.mark.gcp` and are skipped
unless explicitly selected.
