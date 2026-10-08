"""Risk engine: baseline and context-aware scores for each rule match (brief section 5).

    baseline_score = baseline_scores[static rule severity]
    risk_score     = Σ weight_i × component_i            (0-100)

Both are classified into severity bands with the configurable thresholds
(RISK_THRESHOLD_*). The full component breakdown and the top contributors are returned,
so every score can be explained (brief section 16).
"""

import hashlib
from dataclasses import dataclass

from common.config import SeverityThresholds
from models.context import ResourceContext
from models.enums import Severity
from models.events import NormalizedSecurityEvent
from models.risk import COMPONENT_LABELS, ComponentScore, RiskAssessment
from risk import components as comp
from risk.config import RiskModelConfig
from risk.severity import classify_severity
from rules.base import RuleMatch
from rules.config import SecurityRulesConfig
from services.identity import IdentityClassifier


def finding_id(match_key: str) -> str:
    """Deterministic finding ID: the same misconfiguration always maps to the same finding."""
    return "f-" + hashlib.sha256(match_key.encode()).hexdigest()[:24]


@dataclass(frozen=True)
class ScoredMatch:
    match: RuleMatch
    assessment: RiskAssessment

    @property
    def finding_id(self) -> str:
        return finding_id(self.match.match_key)


class RiskEngine:
    def __init__(
        self,
        model: RiskModelConfig,
        rules_config: SecurityRulesConfig,
        identities: IdentityClassifier,
        thresholds: SeverityThresholds,
        top_contributors: int = 3,
    ) -> None:
        self.model = model
        self._rules = rules_config
        self._identities = identities
        self._thresholds = thresholds
        self._top = top_contributors

    def score(
        self,
        match: RuleMatch,
        event: NormalizedSecurityEvent,
        context: ResourceContext,
        all_matches: list[RuleMatch] | None = None,
    ) -> RiskAssessment:
        m = self.model
        member = comp._member(match, self._identities)
        raw = {
            "privilege_severity": comp.privilege(match, m, self._rules.roles),
            "exposure_severity": comp.exposure(match, member, m),
            "asset_sensitivity": comp.asset(context, m, self._rules.storage),
            "scope_severity": comp.scope(match, context, m),
            "identity_risk": comp.identity(match, member, m),
            "contextual_factor": comp.contextual(
                match, event, all_matches or [match], self._identities, m
            ),
        }
        components = {
            name: ComponentScore(
                value=c.value,
                weight=m.weights[name],
                contribution=round(c.value * m.weights[name], 2),
                reason=c.reason,
            )
            for name, c in raw.items()
        }
        score = round(min(100.0, sum(c.contribution for c in components.values())), 1)

        ranked = sorted(components.items(), key=lambda kv: kv[1].contribution, reverse=True)
        contributors = [
            f"{COMPONENT_LABELS[name]} {c.value:g} × {c.weight:g} = {c.contribution:g} pts: "
            f"{c.reason}"
            for name, c in ranked[: self._top]
        ]

        static = match.severity or Severity.MEDIUM
        baseline = m.baseline_scores[static.value]
        return RiskAssessment(
            model_version=m.model_version,
            risk_score=score,
            severity=classify_severity(score, self._thresholds),
            components=components,
            primary_contributors=contributors,
            baseline_score=baseline,
            baseline_severity=classify_severity(baseline, self._thresholds),
        )

    def score_all(
        self, matches: list[RuleMatch], event: NormalizedSecurityEvent, context: ResourceContext
    ) -> list[ScoredMatch]:
        return [ScoredMatch(m, self.score(m, event, context, matches)) for m in matches]
