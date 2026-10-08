import json
import logging

from common.logging import REDACTED, JsonFormatter


def format_record(**extra):
    record = logging.LogRecord("test", logging.WARNING, __file__, 1, "hello %s", ("world",), None)
    for key, value in extra.items():
        setattr(record, key, value)
    return json.loads(JsonFormatter("analyzer").format(record))


def test_output_is_structured_json():
    payload = format_record(event_id="evt-1", risk_score=87)
    assert payload["message"] == "hello world"
    assert payload["severity"] == "WARNING"
    assert payload["service"] == "analyzer"
    assert payload["event_id"] == "evt-1"
    assert payload["risk_score"] == 87
    assert "timestamp" in payload


def test_extras_cannot_override_log_level_or_reserved_keys():
    # A "severity" extra once turned CRITICAL-risk findings into CRITICAL log entries.
    payload = format_record(severity="CRITICAL", message_extra="ok", trace="t")
    assert payload["severity"] == "WARNING"
    assert payload["field_severity"] == "CRITICAL"
    assert payload["field_trace"] == "t"
    assert payload["message_extra"] == "ok"


def test_secret_like_fields_are_redacted():
    payload = format_record(api_token="abc", details={"private_key": "xyz", "rule_id": "IAM-001"})
    assert payload["api_token"] == REDACTED
    assert payload["details"]["private_key"] == REDACTED
    assert payload["details"]["rule_id"] == "IAM-001"
