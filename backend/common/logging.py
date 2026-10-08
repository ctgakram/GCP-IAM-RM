"""Structured JSON logging (brief section 39).

Logs are written as one JSON object per line to stdout. On Cloud Run, Cloud
Logging parses these lines and maps the ``severity`` and ``message`` keys.
Extra context is passed with ``logger.info("...", extra={"event_id": ...})``.
Values whose key looks like a secret are redacted before output.
"""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

_RESERVED_ATTRS = set(vars(logging.LogRecord("", 0, "", 0, "", None, None))) | {
    "message",
    "asctime",
    "taskName",
}

_SECRET_MARKERS = ("secret", "token", "password", "private_key", "authorization", "credential")
REDACTED = "[REDACTED]"

# Keys the formatter owns, plus keys Cloud Logging interprets specially in JSON payloads.
# An `extra` field with one of these names is renamed to "field_<name>" instead of
# silently changing the log entry (e.g. a "severity" extra would change the LOG level).
_PROTECTED_KEYS = {
    "timestamp",
    "severity",
    "service",
    "logger",
    "message",
    "error",
    "time",
    "timestampSeconds",
    "timestampNanos",
    "httpRequest",
    "trace",
    "spanId",
}


def _redact(key: str, value: Any) -> Any:
    if any(marker in key.lower() for marker in _SECRET_MARKERS):
        return REDACTED
    if isinstance(value, dict):
        return {k: _redact(str(k), v) for k, v in value.items()}
    return value


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "severity": record.levelname,
            "service": self.service,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in _RESERVED_ATTRS or key.startswith("_"):
                continue
            name = (
                f"field_{key}"
                if key in _PROTECTED_KEYS or key.startswith("logging.googleapis.com")
                else key
            )
            payload[name] = _redact(key, value)
        if record.exc_info:
            payload["error"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(service: str, level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
