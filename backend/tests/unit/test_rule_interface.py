from datetime import UTC, datetime

import pytest

from models import EventSource, NormalizedSecurityEvent, ResourceContext
from rules.base import RuleMatch, SecurityRule


class _DemoRule(SecurityRule):
    rule_id = "DEMO-001"
    name = "Demo rule"
    description = "Matches SetIamPolicy events; used only to exercise the interface."

    def applies(self, event, context):
        return event.method_name == "SetIamPolicy"

    def evaluate(self, event, context):
        return [RuleMatch(rule_id=self.rule_id, title=self.name, description=self.description,
                          resource=event.resource_name)]


def test_rule_interface_cannot_be_instantiated_directly():
    with pytest.raises(TypeError):
        SecurityRule()


def test_concrete_rule_returns_structured_match():
    now = datetime.now(UTC)
    event = NormalizedSecurityEvent(
        event_id="e", source=EventSource.SYNTHETIC, event_time=now, receive_time=now,
        service_name="svc", method_name="SetIamPolicy", resource_name="projects/p",
    )
    rule = _DemoRule()
    context = ResourceContext(resource_name="projects/p", environment="lab")
    assert rule.applies(event, context)
    matches = rule.evaluate(event, context)
    assert matches[0].rule_id == "DEMO-001"
    assert matches[0].resource == "projects/p"
