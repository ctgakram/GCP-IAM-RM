"""Benchmark workloads (brief section 36): batches of synthetic events for the throughput tests.

A batch cycles through the 11 labelled scenarios. Two shapes:

* ``unique``: every event gets its own principal or resource (a tag appended to the
  scenario's name), as in a real burst of unrelated changes. Each event creates its own
  finding. The tag keeps the classification inputs the same (bucket and service-account
  name patterns, identity domains), so each event matches the same rules and scores the same
  as its base scenario (checked by unit tests).
* ``repeat``: every event of a scenario hits the same binding / resource (tagged with the run
  ID only), so all events of a scenario update one finding (a worst case for document
  contention).

Event IDs are ``syn-bench-<run_id>-<index>``, so a run's events, findings and history rows can
be found and cleaned up. ``duplicate_rate`` marks a share of the events to be delivered twice.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Literal

from models.events import NormalizedSecurityEvent
from synthetic.scenarios import SCENARIOS, ScenarioContext, generate

Workload = Literal["unique", "repeat"]

# scenario -> the name fragment that identifies its principal or resource; the tag is inserted
# where it cannot change a classification pattern (see asset_classification.yaml/identities.yaml)
_UNIQUE_TOKEN: dict[str, tuple[str, str]] = {
    "owner_grant": ("dev.user@", "dev.user.{t}@"),
    "editor_grant": ("app-runtime@", "app-runtime-{t}@"),
    "public_bucket": ("-public-test", "-public-test-{t}"),
    "external_principal": ("contractor@", "contractor.{t}@"),
    "old_service_account_key": ("legacy-batch@", "legacy-batch-{t}@"),
    "sensitive_resource_exposure": ("-prod-customer-data", "-prod-customer-data-{t}"),
    "broad_role_scope": ("data-team@", "data-team-{t}@"),
    "unexpected_key_creation": ("app-runtime@", "app-runtime-{t}@"),
    "service_account_admin": ("ci-runner@", "ci-runner-{t}@"),
    "public_ssh_firewall": ("allow-ssh-from-anywhere", "allow-ssh-from-anywhere-{t}"),
    "benign_bucket_reader": ("-reports-test", "-reports-test-{t}"),
}
if set(_UNIQUE_TOKEN) != set(SCENARIOS):
    raise RuntimeError("every synthetic scenario needs a uniqueness token")


@dataclass(frozen=True)
class BenchEvent:
    index: int
    scenario: str
    event: NormalizedSecurityEvent
    duplicate: bool  # deliver this event twice


def bench_event_id(run_id: str, index: int) -> str:
    return f"syn-bench-{run_id}-{index:05d}"


def bench_tag(run_id: str, index: int) -> str:
    return f"b{run_id}-{index:05d}"


def make_unique(event: NormalizedSecurityEvent, scenario: str, tag: str) -> NormalizedSecurityEvent:
    """Return a copy whose principal/resource name carries `tag` (event ID unchanged)."""
    old, new = _UNIQUE_TOKEN[scenario]
    data = json.loads(event.model_dump_json())
    keep = {k: data.pop(k) for k in ("event_id", "raw_event_reference")}
    text = json.dumps(data)
    if old not in text:
        raise ValueError(f"token {old!r} not found in scenario {scenario}")
    data = json.loads(text.replace(old, new.format(t=tag)))
    return NormalizedSecurityEvent.model_validate({**data, **keep})


def build_batch(
    size: int,
    run_id: str,
    ctx: ScenarioContext,
    workload: Workload = "unique",
    duplicate_rate: float = 0.0,
) -> list[BenchEvent]:
    if size < 1:
        raise ValueError("size must be >= 1")
    if not 0.0 <= duplicate_rate <= 1.0:
        raise ValueError("duplicate_rate must be between 0 and 1")
    names = sorted(SCENARIOS)
    # spread duplicates evenly: event i is duplicated when the running share drops below the rate
    every = round(1 / duplicate_rate) if duplicate_rate else 0
    batch = []
    for i in range(size):
        scenario = names[i % len(names)]
        event = generate(scenario, ctx, event_id=bench_event_id(run_id, i))
        # repeat: one tag for the whole run, so a run never touches the lab's demo findings
        tag = bench_tag(run_id, i) if workload == "unique" else f"b{run_id}"
        event = make_unique(event, scenario, tag)
        duplicate = bool(every) and i % every == every - 1
        batch.append(BenchEvent(i, scenario, event, duplicate=duplicate))
    return batch
