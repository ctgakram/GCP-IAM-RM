"""The analyzer's processing pipeline (brief section 14).

    Receive event -> Deduplicate -> Enrich context -> Run rules -> Score risk ->
    [Persist finding -> Alert -> Remediation policy] -> Record as processed

Phases 3-5 implement everything up to risk scoring plus the historical stores. The
bracketed steps are added in later phases, inside the same claim, so they inherit its
idempotency and failure handling.
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from analyzer.dedup import ClaimResult, ProcessedEventStore
from models.context import ResourceContext
from models.events import NormalizedSecurityEvent
from risk.engine import ScoredMatch
from rules.base import RuleMatch

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class ProcessedEvent:
    event: NormalizedSecurityEvent
    processed_at: datetime
    context: ResourceContext | None = None
    matches: list[RuleMatch] = field(default_factory=list)
    scored: list[ScoredMatch] = field(default_factory=list)


class Scorer(Protocol):
    def score_all(
        self, matches: list[RuleMatch], event: NormalizedSecurityEvent, context: ResourceContext
    ) -> list[ScoredMatch]: ...


class EventSink(Protocol):
    def write(self, result: ProcessedEvent) -> None: ...


class Enricher(Protocol):
    def enrich(self, event: NormalizedSecurityEvent) -> ResourceContext: ...


class Evaluator(Protocol):
    def evaluate(
        self, event: NormalizedSecurityEvent, context: ResourceContext
    ) -> list[RuleMatch]: ...


@dataclass(frozen=True)
class ProcessingOutcome:
    status: ClaimResult
    result: ProcessedEvent | None = None

    @property
    def processed_at(self) -> datetime | None:
        return self.result.processed_at if self.result else None


class EventProcessor:
    def __init__(
        self,
        store: ProcessedEventStore,
        sinks: Sequence[EventSink],
        enricher: Enricher | None = None,
        rules: Evaluator | None = None,
        scorer: Scorer | None = None,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self._store = store
        self._sinks = list(sinks)
        self._enricher = enricher
        self._rules = rules
        self._scorer = scorer
        self._clock = clock

    def process(self, event: NormalizedSecurityEvent) -> ProcessingOutcome:
        claim = self._store.claim(event.event_id, self._clock())
        if claim != ClaimResult.CLAIMED:
            return ProcessingOutcome(status=claim)

        try:
            context = self._enricher.enrich(event) if self._enricher else None
            matches = self._rules.evaluate(event, context) if self._rules and context else []
            scored = self._scorer.score_all(matches, event, context) if self._scorer else []
            result = ProcessedEvent(event, self._clock(), context, matches, scored)
            for sink in self._sinks:
                sink.write(result)
        except Exception:
            # Let the redelivery claim and process the event again.
            self._store.release(event.event_id)
            raise

        self._store.complete(event.event_id, self._clock())
        return ProcessingOutcome(status=ClaimResult.CLAIMED, result=result)
