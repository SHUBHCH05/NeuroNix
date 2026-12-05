"""Centralized risk scoring and exact RiskCategory mapping."""

from typing import Tuple

from app.schemas.common import RiskCategory


def classify_risk(
    score: int,
    *,
    inconclusive: bool = False,
    confirmed_malicious: bool = False,
) -> Tuple[RiskCategory, int, float]:
    """Map numeric risk score to exact RiskCategory and confidence."""
    clamped = max(0, min(100, int(score)))

    if confirmed_malicious and clamped < 75:
        clamped = max(clamped, 78)

    if inconclusive and clamped < 50:
        return RiskCategory.INCONCLUSIVE, clamped, 0.45

    if clamped >= 75:
        return RiskCategory.CRITICAL_RISK, clamped, min(0.98, 0.72 + (clamped - 75) * 0.01)
    if clamped >= 50:
        return RiskCategory.HIGH_RISK, clamped, min(0.92, 0.65 + (clamped - 50) * 0.01)
    if clamped >= 25:
        return RiskCategory.SUSPICIOUS, clamped, min(0.84, 0.55 + (clamped - 25) * 0.01)
    return RiskCategory.LOW_RISK, clamped, 0.70
