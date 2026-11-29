"""Replay dead-lettered events back to the events topic (operational recovery).

Messages land in `security-events-dead-letter` after `max_delivery_attempts` failed pushes,
e.g. when the analyzer is overloaded (Phase 10: 10,000-event burst against 3 instances).
Processing is idempotent (event-ID dedup), so replaying an event that was in fact processed
is acknowledged as a duplicate and does nothing.

Pulls from the inspection subscription, republishes the original data and attributes, and
acknowledges a dead-lettered message only after its republish succeeded. Without --yes it
only lists what it would replay (nothing is acknowledged).

Usage:
  python scripts/replay_dead_letters.py --prefix syn-bench-11290941u10000- [--yes]
"""

from __future__ import annotations

import argparse
from collections import Counter

PROJECT = "mcs-capstone-511004"
SUBSCRIPTION = "security-events-dead-letter-inspect"
TOPIC = "security-events"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--prefix", required=True, help="only replay events whose ID starts with this")
    p.add_argument("--project", default=PROJECT)
    p.add_argument("--yes", action="store_true", help="really replay (default: list only)")
    a = p.parse_args()

    from google.cloud import pubsub_v1

    sub, pub = pubsub_v1.SubscriberClient(), pubsub_v1.PublisherClient()
    sub_path = sub.subscription_path(a.project, SUBSCRIPTION)
    topic = pub.topic_path(a.project, TOPIC)
    counts: Counter[str] = Counter()
    while True:
        resp = sub.pull(request={"subscription": sub_path, "max_messages": 100}, timeout=30)
        if not resp.received_messages:
            break
        ack = []
        for m in resp.received_messages:
            event_id = m.message.attributes.get("event_id", "")
            if not event_id.startswith(a.prefix):
                counts["skipped (other prefix)"] += 1
                continue
            if not a.yes:
                counts["would replay"] += 1
                print(f"would replay {event_id}")
                continue
            attrs = {**m.message.attributes, "replayed_from": "dead-letter"}
            pub.publish(topic, m.message.data, **attrs).result(timeout=60)
            ack.append(m.ack_id)
            counts["replayed"] += 1
            print(f"replayed {event_id}")
        if ack:
            sub.acknowledge(request={"subscription": sub_path, "ack_ids": ack})
        if not a.yes and counts["would replay"] and not ack:
            # unacknowledged messages come back after the ack deadline; stop after one pass
            break
    print(dict(counts))


if __name__ == "__main__":
    main()
