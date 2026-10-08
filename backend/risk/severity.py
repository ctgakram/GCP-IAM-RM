"""Map a 0-100 risk score to a severity band using configurable thresholds."""

from common.config import SeverityThresholds
from models.enums import Severity


def classify_severity(score: float, thresholds: SeverityThresholds | None = None) -> Severity:
    if not 0 <= score <= 100:
        raise ValueError(f"risk score must be within 0-100, got {score}")
    t = thresholds or SeverityThresholds()
    if score >= t.critical:
        return Severity.CRITICAL
    if score >= t.high:
        return Severity.HIGH
    if score >= t.medium:
        return Severity.MEDIUM
    return Severity.LOW
