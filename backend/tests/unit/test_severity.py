import pytest

from common.config import SeverityThresholds
from models.enums import Severity
from risk.severity import classify_severity


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, Severity.LOW),
        (24.99, Severity.LOW),
        (25, Severity.MEDIUM),
        (49.99, Severity.MEDIUM),
        (50, Severity.HIGH),
        (74.99, Severity.HIGH),
        (75, Severity.CRITICAL),
        (100, Severity.CRITICAL),
    ],
)
def test_default_bands(score, expected):
    assert classify_severity(score) == expected


@pytest.mark.parametrize("score", [-0.1, 100.1])
def test_out_of_range_score_rejected(score):
    with pytest.raises(ValueError):
        classify_severity(score)


def test_custom_thresholds():
    thresholds = SeverityThresholds(medium=30, high=60, critical=90)
    assert classify_severity(85, thresholds) == Severity.HIGH
    assert classify_severity(90, thresholds) == Severity.CRITICAL
