"""Current-state scan: Cloud Asset Inventory -> ASSET_INVENTORY events.

Finds risky state that never produced an audit-log event (e.g. defaults Google creates
when an API is enabled) and gives SA-001 real key-age data.

Examples (repository root, backend virtualenv, Application Default Credentials):
  python scripts/scan_current_state.py --project <id>              # summary only
  python scripts/scan_current_state.py --project <id> --evaluate   # + run rules locally
  python scripts/scan_current_state.py --project <id> --publish    # send through pipeline

Unchanged state produces the same event IDs on every scan, so publishing repeatedly
does not create repeated detections (the analyzer acknowledges them as duplicates).
Needs cloudasset.viewer (or Owner) on the project.
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from inventory.scanner import scan_project  # noqa: E402


def project_number(project_id: str) -> str:
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    session = AuthorizedSession(credentials)
    url = f"https://cloudresourcemanager.googleapis.com/v3/projects/{project_id}"
    response = session.get(url, timeout=30)
    response.raise_for_status()
    return response.json()["name"].split("/")[1]


def evaluate_locally(events, project_id: str, number: str) -> None:
    from common.config import Settings
    from rules.config import load_platform_config
    from rules.engine import build_rule_engine
    from services.context import AssetClassifier, ContextEnricher

    settings = Settings(gcp_project_id=project_id, gcp_project_number=number)
    config = load_platform_config(settings.config_dir)
    enricher = ContextEnricher(AssetClassifier(config.assets))  # config-only context
    engine = build_rule_engine(settings, config)
    found = Counter()
    for event in events:
        for m in engine.evaluate(event, enricher.enrich(event)):
            found[m.rule_id] += 1
            print(f"  {m.rule_id:<12} {m.severity:<9} {m.description}")
    print("matches by rule:", dict(sorted(found.items())) or "none")


def publish(events, project_id: str, topic: str) -> None:
    from google.cloud import pubsub_v1

    client = pubsub_v1.PublisherClient()
    path = client.topic_path(project_id, topic)
    futures = [
        client.publish(path, e.model_dump_json().encode(), event_id=e.event_id,
                       source=e.source.value, method_name=e.method_name)
        for e in events
    ]
    for f in futures:
        f.result(timeout=30)
    print(f"published {len(futures)} snapshot events to {topic}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--project", required=True)
    parser.add_argument("--topic", default="security-events")
    parser.add_argument("--evaluate", action="store_true", help="run the rules locally")
    parser.add_argument("--publish", action="store_true", help="publish to Pub/Sub")
    args = parser.parse_args()

    from common.config import Settings

    number = project_number(args.project)
    # Same epoch as the analyzer's scheduled scan, so both produce identical event IDs.
    events = scan_project(args.project, number, Settings().inventory_epoch)
    print(f"snapshot events: {len(events)} "
          f"{dict(Counter(e.method_name.split('.')[-1] for e in events))}")
    if args.evaluate:
        evaluate_locally(events, args.project, number)
    if args.publish:
        publish(events, args.project, args.topic)


if __name__ == "__main__":
    main()
