"""Decode Pub/Sub push requests (wrapped format) into normalized events.

Body shape (Pub/Sub push documentation):
  {"message": {"data": <base64>, "messageId": ..., "publishTime": ..., "attributes": {...}},
   "subscription": "projects/.../subscriptions/...",
   "deliveryAttempt": <int, present when a dead-letter policy is set>}
"""

import base64
import binascii
import json
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from models.events import NormalizedSecurityEvent


class InvalidPushMessage(ValueError):
    """The request is not a decodable push message carrying a NormalizedSecurityEvent."""


class PushMessage(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    data: str = ""
    message_id: str = Field(alias="messageId")
    publish_time: datetime | None = Field(default=None, alias="publishTime")
    attributes: dict[str, str] = Field(default_factory=dict)


class PushEnvelope(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    message: PushMessage
    subscription: str = ""
    delivery_attempt: int | None = Field(default=None, alias="deliveryAttempt")


def parse_envelope(body: object) -> PushEnvelope:
    try:
        return PushEnvelope.model_validate(body)
    except ValidationError as exc:
        raise InvalidPushMessage("not a Pub/Sub push envelope") from exc


def decode_event(envelope: PushEnvelope) -> NormalizedSecurityEvent:
    try:
        raw = base64.b64decode(envelope.message.data, validate=True)
        return NormalizedSecurityEvent.model_validate(json.loads(raw))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidPushMessage("message data is not base64-encoded JSON") from exc
    except ValidationError as exc:
        raise InvalidPushMessage(
            f"message data is not a valid NormalizedSecurityEvent ({exc.error_count()} errors)"
        ) from exc
