"""Analyzer service (Cloud Run, Pub/Sub push subscriber).

Response contract with Pub/Sub (102/200/201/202/204 acknowledge; anything else is
retried with the subscription's backoff, then dead-lettered after
max_delivery_attempts):

* processed or duplicate          -> 200 (ack)
* malformed message               -> 400 (retried, then dead-lettered for inspection)
* same event in progress elsewhere -> 409 (retried later)
* processing error                -> 500 (retried; dead-lettered if it keeps failing)
"""

import logging
import os
from collections.abc import Callable
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from alerting.manager import AlertManager, load_policy
from alerting.providers import build_providers
from alerting.state import FirestoreAlertStateStore, InMemoryAlertStateStore
from analyzer.dedup import (
    ClaimResult,
    FirestoreProcessedEventStore,
    InMemoryProcessedEventStore,
)
from analyzer.processor import EventProcessor
from analyzer.push import InvalidPushMessage, decode_event, parse_envelope
from analyzer.replay import DeadLetterQueue, PubSubDeadLetterQueue, replay_dead_letters
from analyzer.sinks import (
    BigQueryEventSink,
    BigQueryHistoryWriter,
    BigQueryRiskSink,
    FindingSink,
    LogOnlyEventSink,
    RuleMatchLogSink,
)
from common.app import create_service_app
from common.config import Settings, get_settings
from findings.manager import FindingManager
from inventory.scanner import scan_project
from models.events import NormalizedSecurityEvent
from remediation.dispatch import LogDispatcher, PubSubDispatcher
from remediation.policy import load_remediation_policy
from remediation.proposer import RemediationProposer
from remediation.store import FirestoreRemediationStore, InMemoryRemediationStore
from repositories.findings import FirestoreFindingStore, InMemoryFindingStore
from risk.config import load_risk_model
from risk.engine import RiskEngine
from rules.config import load_platform_config
from rules.engine import build_rule_engine
from services.context import AssetClassifier, ContextEnricher, StorageBucketLookup
from services.identity import IdentityClassifier

logger = logging.getLogger("analyzer")

app = create_service_app(
    service="analyzer",
    title="Security Monitor - Analyzer",
    description="Consumes normalized events, runs security rules and calculates risk.",
)


class ScoredRule(BaseModel):
    rule_id: str
    finding_id: str
    risk_score: float
    severity: str
    baseline_score: float
    baseline_severity: str


class PushResponse(BaseModel):
    status: Literal["processed", "duplicate"]
    event_id: str
    matched_rules: list[str] = []
    scores: list[ScoredRule] = []


def build_processor(settings: Settings) -> EventProcessor:
    use_firestore = settings.app_env == "lab" or bool(os.environ.get("FIRESTORE_EMULATOR_HOST"))
    project = settings.gcp_project_id or "local-dev-project"
    if use_firestore:
        store = FirestoreProcessedEventStore(
            project,
            settings.firestore_database,
            lease_seconds=settings.dedup_lease_seconds,
            ttl_days=settings.processed_event_ttl_days,
        )
        findings = FirestoreFindingStore(project, settings.firestore_database)
    else:
        store = InMemoryProcessedEventStore(settings.dedup_lease_seconds)
        findings = InMemoryFindingStore()

    config = load_platform_config(settings.config_dir)
    lab = settings.app_env == "lab"
    enricher = ContextEnricher(
        AssetClassifier(config.assets),
        StorageBucketLookup(settings.gcp_project_id) if lab else None,
    )
    rules = build_rule_engine(settings, config)
    scorer = build_risk_engine(settings)

    sinks = [RuleMatchLogSink()]
    history = None
    if lab:
        sinks.append(BigQueryEventSink(settings.gcp_project_id, settings.bigquery_dataset))
        sinks.append(BigQueryRiskSink(settings.gcp_project_id, settings.bigquery_dataset))
        history = BigQueryHistoryWriter(settings.gcp_project_id, settings.bigquery_dataset)
    else:
        sinks.append(LogOnlyEventSink())
    alerts = get_alert_manager()
    proposer = build_proposer(settings, project, use_firestore)
    sinks.append(
        FindingSink(FindingManager(findings), findings, history, listeners=[alerts, proposer])
    )
    return EventProcessor(store, sinks, enricher=enricher, rules=rules, scorer=scorer)


def build_proposer(settings: Settings, project: str, use_firestore: bool) -> RemediationProposer:
    """Records remediation proposals; the analyzer can never change a resource itself."""
    store = (
        FirestoreRemediationStore(project, settings.firestore_database)
        if use_firestore
        else InMemoryRemediationStore()
    )
    dispatcher = (
        PubSubDispatcher(settings.gcp_project_id, settings.remediation_topic)
        if settings.app_env == "lab"
        else LogDispatcher()
    )
    return RemediationProposer(store, load_remediation_policy(settings.config_dir), dispatcher)


@lru_cache
def get_alert_manager() -> AlertManager:
    settings = get_settings()
    use_firestore = settings.app_env == "lab" or bool(os.environ.get("FIRESTORE_EMULATOR_HOST"))
    project = settings.gcp_project_id or "local-dev-project"
    state = (
        FirestoreAlertStateStore(project, settings.firestore_database)
        if use_firestore
        else InMemoryAlertStateStore()
    )
    history = (
        BigQueryHistoryWriter(
            settings.gcp_project_id,
            settings.bigquery_dataset,
            table="alert_history",
            id_fields=("alert_id", "finding_id", "channel", "status"),
        )
        if settings.app_env == "lab"
        else None
    )
    return AlertManager(
        build_providers(settings),
        state,
        load_policy(settings.config_dir, settings.alert_include_synthetic),
        settings.dashboard_url,
        history_writer=history,
    )


def build_risk_engine(settings: Settings) -> RiskEngine:
    config = load_platform_config(settings.config_dir)
    identities = IdentityClassifier(
        config.identities, settings.gcp_project_id, settings.gcp_project_number
    )
    return RiskEngine(
        load_risk_model(settings.config_dir), config.rules, identities, settings.severity_thresholds
    )


@lru_cache
def get_processor() -> EventProcessor:
    return build_processor(get_settings())


@app.post("/", response_model=PushResponse, tags=["events"])
async def receive_push(
    request: Request, processor: Annotated[EventProcessor, Depends(get_processor)]
) -> PushResponse:
    received_at = datetime.now(UTC)
    envelope = None
    try:
        envelope = parse_envelope(await request.json())
        event = decode_event(envelope)
    except (InvalidPushMessage, ValueError) as exc:  # ValueError covers a non-JSON body
        logger.warning(
            "push message rejected",
            extra={
                "reason": str(exc),
                "message_id": envelope.message.message_id if envelope else None,
                "delivery_attempt": envelope.delivery_attempt if envelope else None,
            },
        )
        raise HTTPException(status_code=400, detail="invalid push message") from None

    context = {
        "event_id": event.event_id,
        "message_id": envelope.message.message_id,
        "delivery_attempt": envelope.delivery_attempt,
        "source": event.source.value,
        "method_name": event.method_name,
    }

    try:
        outcome = await run_in_threadpool(processor.process, event)
    except Exception:
        logger.exception("event processing failed", extra=context)
        raise HTTPException(status_code=500, detail="processing failed") from None

    if outcome.status == ClaimResult.IN_PROGRESS:
        logger.info("event in progress elsewhere; asking for redelivery", extra=context)
        raise HTTPException(status_code=409, detail="event is being processed")

    if outcome.status == ClaimResult.DUPLICATE:
        logger.info("duplicate event acknowledged", extra=context)
        return PushResponse(status="duplicate", event_id=event.event_id)

    publish_time = envelope.message.publish_time
    matched = sorted({m.rule_id for m in outcome.result.matches})
    logger.info(
        "event processed",
        extra={
            **context,
            "matched_rules": matched,
            "ingestion_latency_ms": round(event.ingestion_latency_ms, 1),
            "pubsub_latency_ms": _ms(publish_time, received_at),
            "end_to_end_latency_ms": _ms(event.event_time, outcome.processed_at),
        },
    )
    scores = [
        ScoredRule(
            rule_id=s.match.rule_id,
            finding_id=s.finding_id,
            risk_score=s.assessment.risk_score,
            severity=s.assessment.severity.value,
            baseline_score=s.assessment.baseline_score,
            baseline_severity=s.assessment.baseline_severity.value,
        )
        for s in outcome.result.scored
    ]
    return PushResponse(
        status="processed", event_id=event.event_id, matched_rules=matched, scores=scores
    )


class ScanResponse(BaseModel):
    snapshot_events: int
    processed: int
    duplicates: int
    in_progress: int
    matched_rules: dict[str, int]


def get_scanner() -> Callable[[], list[NormalizedSecurityEvent]]:
    settings = get_settings()
    return lambda: scan_project(
        settings.gcp_project_id, settings.gcp_project_number, settings.inventory_epoch
    )


@app.post("/scan", response_model=ScanResponse, tags=["inventory"])
async def run_inventory_scan(
    processor: Annotated[EventProcessor, Depends(get_processor)],
    scanner: Annotated[Callable[[], list[NormalizedSecurityEvent]], Depends(get_scanner)],
) -> ScanResponse:
    """Current-state scan (Cloud Asset Inventory), called hourly by Cloud Scheduler.

    Snapshot events go through the same processor as audit-log events. Unchanged state
    yields the same event IDs, so it is acknowledged as duplicate and not re-evaluated.
    """
    try:
        events = await run_in_threadpool(scanner)
    except Exception:
        logger.exception("inventory scan failed")
        raise HTTPException(status_code=502, detail="inventory scan failed") from None

    counts = {"processed": 0, "duplicates": 0, "in_progress": 0}
    matched: dict[str, int] = {}
    for event in events:
        try:
            outcome = await run_in_threadpool(processor.process, event)
        except Exception:
            logger.exception("snapshot event processing failed", extra={"event_id": event.event_id})
            raise HTTPException(status_code=500, detail="processing failed") from None
        if outcome.status == ClaimResult.DUPLICATE:
            counts["duplicates"] += 1
        elif outcome.status == ClaimResult.IN_PROGRESS:
            counts["in_progress"] += 1
        else:
            counts["processed"] += 1
            for m in outcome.result.matches:
                matched[m.rule_id] = matched.get(m.rule_id, 0) + 1

    logger.info(
        "inventory scan complete",
        extra={"snapshot_events": len(events), **counts, "matched_rules": matched},
    )
    return ScanResponse(snapshot_events=len(events), matched_rules=matched, **counts)


@app.post("/alerts/test", tags=["alerts"])
async def send_test_alert(
    alerts: Annotated[AlertManager, Depends(get_alert_manager)],
) -> dict:
    """Send one clearly-labelled test message through every configured channel.

    Only identities with run.invoker on the analyzer can call this (Cloud Run IAM). It uses
    no finding data and is still subject to the hourly rate limit.
    """
    result = await run_in_threadpool(alerts.send_test)
    logger.info("test alert", extra=result)
    return result


@app.post("/alerts/digest", tags=["alerts"])
async def send_alert_digest(
    alerts: Annotated[AlertManager, Depends(get_alert_manager)],
) -> dict:
    """Send queued MEDIUM findings as one digest (called daily by Cloud Scheduler)."""
    result = await run_in_threadpool(alerts.send_digest)
    logger.info("alert digest", extra=result)
    return result


def _ms(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return round((end - start).total_seconds() * 1000, 1)


@lru_cache
def get_dead_letter_queue() -> DeadLetterQueue:
    s = get_settings()
    return PubSubDeadLetterQueue(
        s.gcp_project_id, s.pubsub_dead_letter_subscription, s.pubsub_topic
    )


@app.post("/dead-letters/replay", tags=["events"])
async def replay_dead_letter_events(
    queue: Annotated[DeadLetterQueue, Depends(get_dead_letter_queue)],
) -> dict:
    """Replay valid dead-lettered events, each at most DEAD_LETTER_MAX_REPLAYS times (D83).

    Called by Cloud Scheduler; only identities with run.invoker on the analyzer can call it.
    Disabled (404) unless DEAD_LETTER_REPLAY_ENABLED=true.
    """
    s = get_settings()
    if not s.dead_letter_replay_enabled:
        raise HTTPException(status_code=404, detail="dead-letter replay is disabled")
    counts = await run_in_threadpool(
        replay_dead_letters, queue, max_replays=s.dead_letter_max_replays
    )
    logger.info("dead-letter replay", extra={"counts": counts})
    return {"counts": counts}
