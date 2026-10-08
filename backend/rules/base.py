"""Common interface every security rule implements (brief section 15).

A rule only decides *whether* a misconfiguration exists and records the evidence.
It does not assign a risk score: the risk engine scores each ``RuleMatch`` using
context, and the Finding Manager then builds the persisted ``Finding``. Keeping
scoring out of the rules is what makes baseline-vs-context-aware comparison possible.
"""

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from models.context import ResourceContext
from models.events import NormalizedSecurityEvent


class RuleMatch(BaseModel):
    rule_id: str
    title: str
    description: str
    principal: str | None = None
    resource: str
    project: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommended_action: str = ""
    remediation_supported: bool = False


class SecurityRule(ABC):
    rule_id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]

    @abstractmethod
    def applies(self, event: NormalizedSecurityEvent, context: ResourceContext) -> bool:
        """Cheap check: is this event relevant to the rule at all?"""

    @abstractmethod
    def evaluate(
        self, event: NormalizedSecurityEvent, context: ResourceContext
    ) -> list[RuleMatch]:
        """Return one match per violation found (empty list if compliant)."""
