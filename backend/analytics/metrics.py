"""Metric calculations shared by the API and the research scripts (brief section 34)."""

import statistics
from collections import Counter

from synthetic.scenarios import EXPECTED_RULES


def summarize(values: list[float]) -> dict:
    """min / max / mean / median / p95 (nearest-rank) of a sample."""
    if not values:
        return {"n": 0, "min": None, "max": None, "mean": None, "median": None, "p95": None}
    s = sorted(values)
    p95 = s[min(len(s) - 1, max(0, round(0.95 * len(s) + 0.5) - 1))]
    return {
        "n": len(s),
        "min": round(s[0], 1),
        "max": round(s[-1], 1),
        "mean": round(statistics.mean(s), 1),
        "median": round(statistics.median(s), 1),
        "p95": round(p95, 1),
    }


def ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def detection_quality(rows: list[dict]) -> dict:
    """rows: {'raw_event_reference': 'synthetic:<scenario>:<id>', 'matched_rules': [...]}.

    Compares the analyzer's matches with the scenario ground truth (EXPECTED_RULES).
    Demo events ("synthetic:demo-...") and unknown scenarios are skipped.
    """
    tp, fp, fn = Counter(), Counter(), Counter()
    evaluated = correct = 0
    for row in rows:
        parts = (row.get("raw_event_reference") or "").split(":")
        expected = EXPECTED_RULES.get(parts[1]) if len(parts) > 1 else None
        if expected is None:
            continue
        actual = set(row.get("matched_rules") or [])
        evaluated += 1
        correct += actual == expected
        tp.update(actual & expected)
        fp.update(actual - expected)
        fn.update(expected - actual)
    by_rule = []
    for rule in sorted(set(tp) | set(fp) | set(fn)):
        p = ratio(tp[rule], tp[rule] + fp[rule])
        r = ratio(tp[rule], tp[rule] + fn[rule])
        by_rule.append(
            {
                "rule_id": rule,
                "tp": tp[rule],
                "fp": fp[rule],
                "fn": fn[rule],
                "precision": p,
                "recall": r,
                "f1": round(2 * p * r / (p + r), 4) if p and r else None,
            }
        )
    T, F, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    precision, recall = ratio(T, T + F), ratio(T, T + N)
    return {
        "events_evaluated": evaluated,
        "events_fully_correct": correct,
        "tp": T,
        "fp": F,
        "fn": N,
        "precision": precision,
        "recall": recall,
        "f1": round(2 * precision * recall / (precision + recall), 4)
        if precision and recall
        else None,
        "by_rule": by_rule,
    }
