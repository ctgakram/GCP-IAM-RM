"""Alert Manager (brief sections 14 and 18).

Called by the Finding Sink with the finding changes of one processed event:

  1. select changes that may alert (notify_on: created / reopened; synthetic filter)
  2. route by severity: immediate (CRITICAL, HIGH) / digest (MEDIUM) / dashboard only (LOW)
  3. storm prevention: per-finding cooldown, then ONE message per event and channel,
     an idempotency claim per (event, channel), and an hourly cap per channel
  4. deliver through every configured provider; record every outcome
     (SENT / LOGGED / SUPPRESSED / FAILED) in Firestore `alerts` and BigQuery `alert_history`

A delivery failure is recorded and logged but never raised: alerting must not block or
re-trigger event processing.
"""

import hashlib
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path

import yaml

from alerting.providers import AlertItem, AlertMessage, DeliveryError, NotificationProvider
from alerting.state import AlertStateStore

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class AlertPolicy:
    notify_on: tuple[str, ...] = ("created", "reopened")
    immediate_severities: tuple[str, ...] = ("CRITICAL", "HIGH")
    digest_severities: tuple[str, ...] = ("MEDIUM",)
    cooldown: timedelta = timedelta(minutes=360)
    max_per_hour: int = 20
    include_synthetic: bool = False
    explanation_lines: int = 3


@lru_cache
def load_policy(config_dir: str, include_synthetic: bool | None = None) -> AlertPolicy:
    data = yaml.safe_load((Path(config_dir) / "alerting.yaml").read_text(encoding="utf-8")) or {}
    return AlertPolicy(
        notify_on=tuple(data.get("notify_on", ["created", "reopened"])),
        immediate_severities=tuple(data.get("immediate_severities", ["CRITICAL", "HIGH"])),
        digest_severities=tuple(data.get("digest_severities", ["MEDIUM"])),
        cooldown=timedelta(minutes=int(data.get("cooldown_minutes", 360))),
        max_per_hour=int(data.get("max_alerts_per_hour_per_channel", 20)),
        include_synthetic=bool(data.get("include_synthetic", False))
        if include_synthetic is None
        else include_synthetic,
        explanation_lines=int(data.get("explanation_lines", 3)),
    )


def _id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:24]


class AlertManager:
    def __init__(
        self,
        providers: list[NotificationProvider],
        state: AlertStateStore,
        policy: AlertPolicy,
        dashboard_url: str,
        history_writer=None,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self.providers = providers
        self.state = state
        self.policy = policy
        self._url = dashboard_url.rstrip("/")
        self._history = history_writer
        self._clock = clock

    # -- called by the Finding Sink -------------------------------------------------------------

    def on_changes(self, event, changes) -> None:
        try:
            self._handle(event, changes)
        except Exception:  # noqa: BLE001 - alerting never breaks event processing
            logger.exception("alerting failed", extra={"event_id": event.event_id})

    def _handle(self, event, changes) -> None:
        p = self.policy
        now = self._clock()
        immediate, rows = [], []
        for c in changes:
            f = c.finding
            if c.kind not in p.notify_on or (f.synthetic and not p.include_synthetic):
                continue
            sev = f.severity.value
            if sev in p.digest_severities:
                self.state.queue_digest(f.finding_id, self._item_dict(f, c.kind, event))
                rows.append(self._row(f, event, "digest", "QUEUED", "queued for digest", now))
            elif sev in p.immediate_severities:
                if self.state.in_cooldown(f.finding_id, now, p.cooldown):
                    rows.append(self._row(f, event, "all", "SUPPRESSED", "cooldown", now))
                else:
                    immediate.append((f, c.kind))
        if immediate:
            message = AlertMessage(
                event_id=event.event_id,
                method_name=event.method_name,
                actor=event.principal_email,
                items=[self._item(f, kind) for f, kind in immediate],
            )
            rows += self._deliver(message, [f for f, _ in immediate], event, now)
        self._persist(rows)

    # -- channel check (called by /alerts/test) ---------------------------------------------------

    def send_test(self) -> dict:
        now = self._clock()
        item = AlertItem(
            finding_id="test",
            rule_id="TEST",
            title="Test alert - channel check",
            severity="LOW",
            risk_score=0.0,
            baseline_score=None,
            principal=None,
            resource="(none)",
            environment=None,
            contributors=["This is a test message from the GCP Security Monitor."],
            recommended_action="No action needed.",
            url=self._url,
            change="test",
            synthetic=True,
        )
        message = AlertMessage(
            event_id=f"test-{now:%Y%m%d%H%M%S}",
            method_name="channel test",
            actor=None,
            items=[item],
        )
        return {"channels": {p.channel: self._send(p, message, now)[0] for p in self.providers}}

    # -- digest (called by the scheduled /alerts/digest endpoint) --------------------------------

    def send_digest(self) -> dict:
        now = self._clock()
        queued = self.state.drain_digest()
        if not queued:
            return {"items": 0, "channels": {}}
        items = [AlertItem(**q["item"]) for q in queued]
        message = AlertMessage(
            event_id=f"digest-{now:%Y%m%d%H%M}",
            method_name="digest",
            actor=None,
            items=items,
            digest=True,
        )
        outcomes = {}
        rows = []
        for provider in self.providers:
            status, reason = self._send(provider, message, now)
            outcomes[provider.channel] = status
            for q in queued:
                rows.append(
                    {
                        **q["row"],
                        "alert_id": _id(message.event_id, provider.channel, q["row"]["finding_id"]),
                        "channel": provider.channel,
                        "status": status,
                        "reason": reason,
                        "created_at": now.isoformat(),
                        "sent_at": now.isoformat() if status in ("SENT", "LOGGED") else None,
                    }
                )
        self._persist(rows)
        return {"items": len(items), "channels": outcomes}

    # -- internals --------------------------------------------------------------------------------

    def _deliver(self, message: AlertMessage, findings, event, now) -> list[dict]:
        rows = []
        for provider in self.providers:
            alert_id = _id(event.event_id, provider.channel)
            if not self.state.claim(alert_id, now):
                continue  # this event was already alerted on this channel (redelivery)
            status, reason = self._send(provider, message, now)
            for f in findings:
                rows.append(
                    self._row(
                        f,
                        event,
                        provider.channel,
                        status,
                        reason,
                        now,
                        sent=status in ("SENT", "LOGGED"),
                        alert_id=alert_id,
                    )
                )
                if status in ("SENT", "LOGGED"):
                    self.state.mark_alerted(f.finding_id, now)
        return rows

    def _send(self, provider, message, now) -> tuple[str, str]:
        if not self.state.take_rate_token(provider.channel, now, self.policy.max_per_hour):
            logger.warning("alert suppressed by rate limit", extra={"channel": provider.channel})
            return "SUPPRESSED", "rate limit"
        try:
            provider.send(message)
        except DeliveryError as exc:
            logger.error(
                "alert delivery failed",
                extra={"channel": provider.channel, "reason": str(exc)[:300]},
            )
            return "FAILED", str(exc)[:300]
        logger.info("alert sent", extra={"channel": provider.channel, "subject": message.subject})
        return ("LOGGED" if provider.channel == "log" else "SENT"), ""

    def _item(self, f, kind) -> AlertItem:
        contributors = (f.risk.primary_contributors if f.risk else [])[
            : self.policy.explanation_lines
        ]
        return AlertItem(
            finding_id=f.finding_id,
            rule_id=f.rule_id,
            title=f.title,
            severity=f.severity.value,
            risk_score=f.risk_score,
            baseline_score=f.baseline_score,
            principal=f.principal,
            resource=f.resource,
            environment=f.environment,
            contributors=list(contributors),
            recommended_action=f.recommended_action,
            url=f"{self._url}/findings/{f.finding_id}",
            change=kind,
            synthetic=f.synthetic,
        )

    def _item_dict(self, f, kind, event) -> dict:
        from dataclasses import asdict

        return {
            "item": asdict(self._item(f, kind)),
            "row": self._row(f, event, "digest", "QUEUED", "", self._clock()),
        }

    def _row(self, f, event, channel, status, reason, now, sent=False, alert_id=None) -> dict:
        return {
            "alert_id": alert_id or _id(event.event_id, channel, f.finding_id),
            "finding_id": f.finding_id,
            "group_key": event.event_id,
            "channel": channel,
            "severity": f.severity.value,
            "status": status,
            "reason": reason,
            "rule_id": f.rule_id,
            "event_id": event.event_id,
            "risk_score": f.risk_score,
            "event_time": event.event_time.isoformat(),
            "synthetic": f.synthetic,
            "created_at": now.isoformat(),
            "sent_at": now.isoformat() if sent else None,
        }

    def _persist(self, rows: list[dict]) -> None:
        for r in rows:
            self.state.record(_id(r["alert_id"], r["finding_id"], r["channel"], r["status"]), r)
        if self._history and rows:
            try:
                self._history.write(rows)
            except Exception:  # noqa: BLE001 - history is best effort; Firestore holds the record
                logger.exception("alert history write failed")
