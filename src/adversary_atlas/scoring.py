"""Transparent, explainable prioritization; not a verdict that an IOC is malicious."""
from __future__ import annotations

from dataclasses import dataclass

from .models import Indicator


@dataclass(frozen=True, slots=True)
class Score:
    value: int
    level: str
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {"value": self.value, "level": self.level, "reasons": list(self.reasons)}


def score_indicator(indicator: Indicator) -> Score:
    """Score record completeness and analyst context, never infer maliciousness from type."""
    score = 0
    reasons: list[str] = []
    if indicator.evidence:
        score += min(40, 20 * len(indicator.evidence))
        reasons.append(f"{len(indicator.evidence)} evidence source(s) attached")
    else:
        reasons.append("No evidence attached; treat as unverified")
    if any(item.confidence == "high" for item in indicator.evidence):
        score += 25
        reasons.append("At least one source marked high confidence")
    elif any(item.confidence == "medium" for item in indicator.evidence):
        score += 15
        reasons.append("At least one source marked medium confidence")
    if indicator.context.strip():
        score += 10
        reasons.append("Analyst context supplied")
    if indicator.tags:
        score += 5
        reasons.append("Tags supplied")
    score = min(score, 100)
    level = "high" if score >= 70 else "medium" if score >= 35 else "low"
    return Score(score, level, tuple(reasons))
