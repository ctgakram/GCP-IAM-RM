"""The analyzer's processing pipeline (brief section 14).

    Receive event -> Deduplicate -> [Enrich context -> Run rules -> Score risk ->
    Persist finding -> Alert -> Remediation policy] -> Record as processed

Phase 3 implements receive, deduplicate and the historical event store. The bracketed
steps are added in later phases as further ``steps``, so they inherit the same
idempotency and failure handling.
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from analyzer.dedup import ClaimResult, ProcessedEventStore
from analyzer.sinks import EventSink
from models.events import NormalizedSecurityEvent

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class ProcessingOutcome:
    status: ClaimResult
    processed_at: datetime | None = None


class EventProcessor:
    def __init__(
        self,
        store: ProcessedEventStore,
        sinks: Sequence[EventSink],
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self._store = store
        self._sinks = list(sinks)
        self._clock = clock

    def process(self, event: NormalizedSecurityEvent) -> ProcessingOutcome:
        claim = self._store.claim(event.event_id, self._clock())
        if claim != ClaimResult.CLAIMED:
            return ProcessingOutcome(status=claim)

        try:
            processed_at = self._clock()
            for sink in self._sinks:
                sink.write(event, processed_at)
        except Exception:
            # Let the redelivery claim and process the event again.
            self._store.release(event.event_id)
            raise

        self._store.complete(event.event_id, self._clock())
        return ProcessingOutcome(status=ClaimResult.CLAIMED, processed_at=processed_at)
