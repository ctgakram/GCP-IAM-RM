"""Demo data for the dashboard (brief section 56): 3 critical, 5 high, 8 medium, 5 low.

Every demo finding is produced by the real rules and risk model (backend/demo/seed.py),
so scores and explanations are genuine model output. Model ctx-1.0 does not score any rule
violation below 25, so the 5 LOW findings cannot be produced honestly; the script reports
that shortfall instead of fabricating findings.

Modes (repository root, backend virtualenv):
  python scripts/seed_demo_data.py                      # preview only (no writes)
  python scripts/seed_demo_data.py --publish --project <id>
      # publishes the selected synthetic events to Pub/Sub; the deployed pipeline creates
      # the findings (marked synthetic) exactly as for any other event

Offline alternative: run the API with API_DATA_SOURCE=demo; it builds the same dataset in
memory and never touches GCP.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from demo.seed import TARGET, build_demo_dataset  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--project", help="GCP project ID (required with --publish)")
    parser.add_argument("--topic", default="security-events")
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()

    dataset = build_demo_dataset(project=args.project or "secmon-demo")
    print(f"target per severity : { {s.value: n for s, n in TARGET.items()} }")
    print(f"achieved (findings) : {dataset.achieved}")
    if dataset.shortfall:
        print(f"shortfall           : {dataset.shortfall}  (not fabricated, see docstring)")
    for f in sorted(dataset.store.findings.values(), key=lambda f: -f.risk_score):
        print(f"  {f.severity.value:<9} {f.risk_score:>5}  {f.rule_id:<12} {f.environment:<12} "
              f"{f.resource}")

    if args.publish:
        if not args.project:
            parser.error("--publish requires --project")
        from google.cloud import pubsub_v1

        client = pubsub_v1.PublisherClient()
        topic = client.topic_path(args.project, args.topic)
        futures = [
            client.publish(topic, e.model_dump_json().encode(), event_id=e.event_id,
                           source=e.source.value, method_name=e.method_name, scenario="demo")
            for e in dataset.selected_events
        ]
        for future in futures:
            future.result(timeout=30)
        print(f"published {len(futures)} demo events to {args.topic}")


if __name__ == "__main__":
    main()
