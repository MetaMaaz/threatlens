"""Threat scoring engine.

Implements the weighted scoring model from the spec:

    Threat Score = (Reputation x 0.4) + (FeedCount x 0.2)
                 + (Confidence x 0.2) + (HistoricalActivity x 0.2)

All inputs are normalised to 0-100 before weighting, so the output is also
bounded to 0-100. Risk levels follow the spec thresholds.
"""
from __future__ import annotations

from dataclasses import dataclass

WEIGHTS = {"reputation": 0.4, "feed_count": 0.2, "confidence": 0.2, "historical": 0.2}


@dataclass
class ScoreInputs:
    reputation: float = 0.0      # 0-100, higher = more malicious
    feed_count: int = 0          # number of feeds the IOC appears in
    confidence: int = 50         # analyst confidence 0-100
    historical_sightings: int = 0
    malware_associated: bool = False


def _norm_feed_count(feed_count: int) -> float:
    # 5+ feeds saturates the component at 100.
    return min(feed_count, 5) / 5 * 100


def _norm_historical(sightings: int) -> float:
    # 10+ sightings saturates at 100.
    return min(sightings, 10) / 10 * 100


def calculate_threat_score(inp: ScoreInputs) -> float:
    score = (
        inp.reputation * WEIGHTS["reputation"]
        + _norm_feed_count(inp.feed_count) * WEIGHTS["feed_count"]
        + inp.confidence * WEIGHTS["confidence"]
        + _norm_historical(inp.historical_sightings) * WEIGHTS["historical"]
    )
    if inp.malware_associated:
        score = min(100.0, score + 10)  # malware link is a meaningful bump
    return round(min(100.0, max(0.0, score)), 1)


def risk_level(score: float) -> str:
    if score <= 25:
        return "Low"
    if score <= 50:
        return "Medium"
    if score <= 75:
        return "High"
    return "Critical"
