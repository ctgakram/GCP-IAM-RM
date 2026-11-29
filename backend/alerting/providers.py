"""Notification providers behind one interface (brief section 18).

    NotificationProvider
        ├── SlackProvider  (incoming webhook)
        ├── EmailProvider  (SMTP with STARTTLS)
        └── LogProvider    (no delivery; used when no channel is configured)

Every provider retries once with a short backoff and raises DeliveryError on failure;
the Alert Manager records the failure and never lets it break event processing.
Secrets (webhook URL, SMTP password) are never logged.
"""

import json
import logging
import smtplib
import time
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Protocol

logger = logging.getLogger(__name__)


class DeliveryError(Exception):
    pass


@dataclass(frozen=True)
class AlertItem:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    risk_score: float
    baseline_score: float | None
    principal: str | None
    resource: str
    environment: str | None
    contributors: list[str]
    recommended_action: str
    url: str
    change: str  # created / reopened
    synthetic: bool


@dataclass(frozen=True)
class AlertMessage:
    """One message per event (several findings of one change are grouped together)."""

    event_id: str
    method_name: str
    actor: str | None
    items: list[AlertItem] = field(default_factory=list)
    digest: bool = False

    @property
    def subject(self) -> str:
        top = max(self.items, key=lambda i: i.risk_score)
        kind = "Digest" if self.digest else top.severity
        more = f" (+{len(self.items) - 1} more)" if len(self.items) > 1 else ""
        return f"[SecMon {kind}] {top.title}{more}"

    def text(self) -> str:
        lines = [self.subject, ""]
        if not self.digest:
            lines.append(
                f"Change: {self.method_name} by {self.actor or 'unknown'} (event {self.event_id})"
            )
            lines.append("")
        for i in self.items:
            tag = " [SYNTHETIC]" if i.synthetic else ""
            lines += [
                f"{i.severity} {i.risk_score:.1f}/100 (baseline {i.baseline_score or 0:.0f}) "
                f"{i.rule_id} {i.title}{tag}",
                f"  identity : {i.principal or '-'}",
                f"  resource : {i.resource} ({i.environment or '?'})",
                *[f"  why      : {c}" for c in i.contributors],
                f"  action   : {i.recommended_action}",
                f"  details  : {i.url}",
                "",
            ]
        return "\n".join(lines)


class NotificationProvider(Protocol):
    channel: str

    def send(self, message: AlertMessage) -> None: ...


def _retry(fn, attempts: int = 2, backoff_seconds: float = 1.0):
    last = None
    for attempt in range(attempts):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - re-raised as DeliveryError below
            last = exc
            if attempt + 1 < attempts:
                time.sleep(backoff_seconds * (attempt + 1))
    raise DeliveryError(f"{type(last).__name__}: {last}") from last


class LogProvider:
    channel = "log"

    def send(self, message: AlertMessage) -> None:
        logger.info(
            "alert (log channel)",
            extra={
                "subject": message.subject,
                "event_id": message.event_id,
                "finding_ids": [i.finding_id for i in message.items],
            },
        )


def slack_escape(text: object) -> str:
    """Escape Slack mrkdwn control characters (Slack "Formatting text" documentation).

    Principal and resource names come from the monitored events and are untrusted: unescaped,
    ``<https://evil.example|Open in dashboard>`` would render as a link and ``<!channel>``
    would notify the whole channel (alert manipulation, docs/threat-model.md).
    """
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackProvider:
    channel = "slack"

    def __init__(self, webhook_url: str, timeout: float = 10.0) -> None:
        if not webhook_url.startswith("https://hooks.slack.com/"):
            raise ValueError("Slack webhook URL must start with https://hooks.slack.com/")
        self._url = webhook_url
        self._timeout = timeout

    def payload(self, message: AlertMessage) -> dict:
        blocks = [{"type": "header", "text": {"type": "plain_text", "text": message.subject[:150]}}]
        for i in message.items[:10]:  # Slack limits message size; the rest is in the dashboard
            e = slack_escape
            why = "\n".join(f"• {e(c)}" for c in i.contributors)
            blocks.append(
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*{i.severity} {i.risk_score:.1f}/100* "
                            f"(baseline {i.baseline_score or 0:.0f}) · `{e(i.rule_id)}` "
                            f"{e(i.title)}{' · _synthetic_' if i.synthetic else ''}\n"
                            f"*Identity:* {e(i.principal or '-')}\n*Resource:* {e(i.resource)}\n"
                            f"{why}\n*Action:* {e(i.recommended_action)}\n"
                            f"<{e(i.url)}|Open in dashboard>"
                        )[:2900],
                    },
                }
            )
        return {"text": message.subject, "blocks": blocks}

    def send(self, message: AlertMessage) -> None:
        body = json.dumps(self.payload(message)).encode()

        def post():
            req = urllib.request.Request(  # noqa: S310 - URL validated to hooks.slack.com
                self._url, data=body, headers={"Content-Type": "application/json"}, method="POST"
            )
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:  # noqa: S310
                if resp.status != 200:
                    raise DeliveryError(f"Slack returned HTTP {resp.status}")

        _retry(post)


class EmailProvider:
    channel = "email"

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        sender: str,
        recipients: list[str],
        timeout: float = 15.0,
    ) -> None:
        if not (host and sender and recipients):
            raise ValueError("email channel needs host, sender and at least one recipient")
        self._host, self._port = host, port
        self._username, self._password = username, password
        self._sender, self._recipients = sender, recipients
        self._timeout = timeout

    def build(self, message: AlertMessage) -> EmailMessage:
        msg = EmailMessage()
        msg["Subject"] = message.subject
        msg["From"] = self._sender
        msg["To"] = ", ".join(self._recipients)
        msg.set_content(message.text())
        return msg

    def send(self, message: AlertMessage) -> None:
        email = self.build(message)

        def deliver():
            with smtplib.SMTP(self._host, self._port, timeout=self._timeout) as smtp:
                smtp.starttls()
                if self._username:
                    smtp.login(self._username, self._password)
                smtp.send_message(email)

        _retry(deliver)


def build_providers(settings) -> list[NotificationProvider]:
    providers: list[NotificationProvider] = []
    if settings.alert_slack_webhook_url:
        providers.append(SlackProvider(settings.alert_slack_webhook_url))
    recipients = [r.strip() for r in settings.alert_email_to.split(",") if r.strip()]
    if settings.alert_smtp_host and settings.alert_email_from and recipients:
        providers.append(
            EmailProvider(
                settings.alert_smtp_host,
                settings.alert_smtp_port,
                settings.alert_smtp_username,
                settings.alert_smtp_password,
                settings.alert_email_from,
                recipients,
            )
        )
    return providers or [LogProvider()]
