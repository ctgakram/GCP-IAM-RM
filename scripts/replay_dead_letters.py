"""Replay dead-lettered events back to the events topic (operational recovery).

Messages land in `security-events-dead-letter` after `max_delivery_attempts` failed pushes,
e.g. when the analyzer is overloaded (Phase 10: 10,000-event burst against 3 instances).
Since Phase 11 the analyzer also replays them on a schedule (POST /dead-letters/replay,
D83); this script is the manual tool for the rest, e.g. messages that reached the
automatic replay limit, or one batch selected by event-ID prefix.

Same logic as the scheduled job (backend/analyzer/replay.py): only valid events are
republished, a message is acknowledged only after its republish succeeded, and processing
is idempotent (a replayed event that was in fact processed is acknowledged as a duplicate).
`--max-replays` can be raised for a deliberate manual retry. Without --yes it only lists.

Usage:
  python scripts/replay_dead_letters.py --prefix syn-bench-11290941u10000- [--yes]
  python scripts/replay_dead_letters.py --prefix "" --max-replays 10 --yes   # everything
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from analyzer.replay import PubSubDeadLetterQueue, replay_dead_letters

PROJECT = "mcs-capstone-511004"
SUBSCRIPTION = "security-events-dead-letter-inspect"
TOPIC = "security-events"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--prefix", required=True,
                   help='only replay events whose ID starts with this ("" = all)')
    p.add_argument("--project", default=PROJECT)
    p.add_argument("--max-replays", type=int, default=3,
                   help="skip messages already replayed this many times (default 3)")
    p.add_argument("--max-messages", type=int, default=10_000)
    p.add_argument("--yes", action="store_true", help="really replay (default: list only)")
    a = p.parse_args()

    queue = PubSubDeadLetterQueue(a.project, SUBSCRIPTION, TOPIC)
    counts = replay_dead_letters(
        queue,
        max_messages=a.max_messages,
        max_replays=a.max_replays,
        select=lambda m: m.attributes.get("event_id", "").startswith(a.prefix),
        execute=a.yes,
    )
    print(counts)
    if not a.yes:
        print("list only; run again with --yes to replay")


if __name__ == "__main__":
    main()
