from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from models import EventSource, NormalizedSecurityEvent, PrincipalType, RiskComponents

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def make_event(**overrides):
    data = {
        "event_id": "evt-1",
        "source": EventSource.SYNTHETIC,
        "event_time": T0,
        "receive_time": T0 + timedelta(milliseconds=1500),
        "service_name": "cloudresourcemanager.googleapis.com",
        "method_name": "SetIamPolicy",
        "principal_email": "admin@example.test",
        "principal_type": PrincipalType.USER,
        "project_id": "lab-project",
        "resource_name": "projects/lab-project",
    }
    data.update(overrides)
    return NormalizedSecurityEvent(**data)


def test_valid_event_and_latency():
    event = make_event()
    assert event.ingestion_latency_ms == 1500


def test_naive_timestamp_rejected():
    with pytest.raises(ValidationError):
        make_event(event_time=datetime(2026, 1, 1, 12, 0, 0))


def test_unknown_fields_rejected():
    with pytest.raises(ValidationError):
        make_event(unexpected="value")


def test_empty_event_id_rejected():
    with pytest.raises(ValidationError):
        make_event(event_id="")


def test_event_is_immutable():
    event = make_event()
    with pytest.raises(ValidationError):
        event.event_id = "changed"


def test_risk_components_must_be_0_to_100():
    values = dict.fromkeys(RiskComponents.model_fields, 50)
    RiskComponents(**values)
    with pytest.raises(ValidationError):
        RiskComponents(**{**values, "exposure_severity": 101})
