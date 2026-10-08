"""Normalized internal event model (brief section 10).

Different GCP services emit differently shaped audit records. The ingestion
service converts each one into this single model before publishing to Pub/Sub,
so the analyzer never has to know about service-specific layouts.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from models.enums import ChangeType, EventSource, PrincipalType


class NormalizedSecurityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(min_length=1, max_length=512)
    source: EventSource
    event_time: datetime
    receive_time: datetime

    service_name: str = Field(min_length=1, max_length=256)
    method_name: str = Field(min_length=1, max_length=512)

    principal_email: str | None = Field(default=None, max_length=512)
    principal_type: PrincipalType = PrincipalType.UNKNOWN

    project_id: str | None = None
    folder_id: str | None = None
    organization_id: str | None = None

    resource_name: str = Field(min_length=1, max_length=2048)
    resource_type: str | None = None

    operation: str | None = None
    change_type: ChangeType = ChangeType.OTHER

    before_state: dict[str, Any] | None = None
    after_state: dict[str, Any] | None = None

    # Pointer back to the original record (e.g. Cloud Logging logName + insertId),
    # kept for research/debugging without copying the full raw payload everywhere.
    raw_event_reference: str | None = None

    @field_validator("event_time", "receive_time")
    @classmethod
    def _timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware (UTC)")
        return value

    @property
    def ingestion_latency_ms(self) -> float:
        """Time from GCP recording the change to our ingestion service receiving it."""
        return (self.receive_time - self.event_time).total_seconds() * 1000
