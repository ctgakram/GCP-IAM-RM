"""Synthetic event generator (brief section 31).

Produces realistic NormalizedSecurityEvents (source=SYNTHETIC) and either writes them
to a JSON Lines file or publishes them to the Pub/Sub events topic, where the analyzer
processes them exactly like real events.

Examples (run from the repository root, with the backend virtualenv's Python):
  python scripts/generate_test_events.py --list
  python scripts/generate_test_events.py --scenario all --output events.jsonl
  python scripts/generate_test_events.py --scenario owner_grant --publish --project <id>
  python scripts/generate_test_events.py --scenario editor_grant --publish --duplicate \
      --project <id>
  python scripts/generate_test_events.py --invalid --publish --project <id>    # dead-letter test

Publishing uses Application Default Credentials (gcloud auth application-default login).
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from synthetic.scenarios import SCENARIOS, ScenarioContext, generate  # noqa: E402


def build_events(args: argparse.Namespace) -> list:
    if args.scenario is None:  # default: every scenario, unless only --invalid was asked for
        names = [] if args.invalid else sorted(SCENARIOS)
    elif args.scenario == ["all"]:
        names = sorted(SCENARIOS)
    else:
        names = args.scenario
    ctx = ScenarioContext(project_id=args.project or "lab-project")
    return [generate(name, ctx) for name in names for _ in range(args.count)]


def publish(args: argparse.Namespace, events: list) -> None:
    from google.cloud import pubsub_v1

    client = pubsub_v1.PublisherClient()
    topic = client.topic_path(args.project, args.topic)
    futures = []

    if args.invalid:
        # Deliberately not a NormalizedSecurityEvent: the analyzer rejects it with 400,
        # Pub/Sub retries it, then moves it to the dead-letter topic.
        futures.append(client.publish(topic, b'{"not": "an event"}', source="SYNTHETIC_INVALID"))

    for event in events:
        data = event.model_dump_json().encode()
        copies = 2 if args.duplicate else 1
        for _ in range(copies):
            futures.append(
                client.publish(
                    topic,
                    data,
                    event_id=event.event_id,
                    source=event.source.value,
                    method_name=event.method_name,
                    scenario=event.raw_event_reference.split(":")[1],
                )
            )

    for future in futures:
        print(f"published message {future.result(timeout=30)}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    parser.add_argument("--scenario", nargs="+", help="scenario names or 'all' (default: all)")
    parser.add_argument("--count", type=int, default=1, help="events per scenario")
    parser.add_argument("--project", help="GCP project ID (required with --publish)")
    parser.add_argument("--topic", default="security-events")
    parser.add_argument("--output", help="write events as JSON Lines to this file")
    parser.add_argument("--publish", action="store_true", help="publish to Pub/Sub")
    parser.add_argument("--duplicate", action="store_true", help="publish every event twice")
    parser.add_argument("--invalid", action="store_true", help="also publish one malformed message")
    args = parser.parse_args()

    if args.list:
        print("\n".join(sorted(SCENARIOS)))
        return
    if args.publish and not args.project:
        parser.error("--publish requires --project")

    events = build_events(args)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            for event in events:
                fh.write(event.model_dump_json() + "\n")
        print(f"wrote {len(events)} events to {args.output}")
    if args.publish:
        publish(args, events)
    if not args.output and not args.publish:
        for event in events:
            print(json.dumps(json.loads(event.model_dump_json()), indent=2))


if __name__ == "__main__":
    main()
