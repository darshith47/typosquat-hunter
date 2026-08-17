"""
Brand Exposure Score Engine
============================
Computes the Brand Exposure Score (0–100) for a monitored target domain.

Exposure summarises the overall lookalike-domain risk landscape.
It is separate from any individual candidate's Risk Score.

All weights come from config/exposure_weights.py.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from config.exposure_weights import (
    EXPOSURE_WEIGHTS,
    RECENT_REG_DAYS,
    MAX_CHANGES_CAP,
    EXPOSURE_LEVELS,
)


def _exposure_level(score: int) -> str:
    for level, (lo, hi) in EXPOSURE_LEVELS.items():
        if lo <= score <= hi:
            return level
    return "Low"


def compute_exposure(
    total_candidates: int,
    resolving_count:  int,
    high_risk_count:  int,
    critical_count:   int,
    mx_count:         int,
    recent_reg_count: int,
    p1_count:         int,
    recent_changes:   int,
) -> dict:
    """
    Compute Brand Exposure Score.

    Parameters
    ----------
    total_candidates : int  total candidates generated for this target
    resolving_count  : int  number that resolve via DNS
    high_risk_count  : int  number rated High risk (not including Critical)
    critical_count   : int  number rated Critical
    mx_count         : int  number with MX configured
    recent_reg_count : int  number registered within RECENT_REG_DAYS
    p1_count         : int  number assigned P1 priority
    recent_changes   : int  infrastructure changes detected in last scan

    Returns
    -------
    dict:
      score         int 0–100
      level         str
      signals       list[dict]  per-signal breakdown
      summary       dict        raw counts for display
    """
    if total_candidates == 0:
        return {
            "score":   0,
            "level":   "Low",
            "signals": [],
            "summary": {
                "total_candidates": 0,
                "resolving_count":  0,
                "high_risk_count":  0,
                "critical_count":   0,
                "mx_count":         0,
                "recent_reg_count": 0,
                "p1_count":         0,
                "recent_changes":   0,
            },
        }

    def ratio(n: int) -> float:
        return min(1.0, n / max(1, total_candidates))

    # Normalise changes (cap then divide by cap)
    changes_norm = min(recent_changes, MAX_CHANGES_CAP) / MAX_CHANGES_CAP

    signal_values = {
        "critical_ratio":  ratio(critical_count),
        "high_risk_ratio": ratio(high_risk_count),
        "resolving_ratio": ratio(resolving_count),
        "mx_ratio":        ratio(mx_count),
        "recent_reg_ratio":ratio(recent_reg_count),
        "p1_ratio":        ratio(p1_count),
        "changes_score":   changes_norm,
    }

    signals: list[dict] = []
    raw_total = 0.0

    signal_labels = {
        "critical_ratio":  "Critical-risk candidate ratio",
        "high_risk_ratio": "High-risk candidate ratio",
        "resolving_ratio": "Resolving domain ratio",
        "mx_ratio":        "MX-enabled domain ratio",
        "recent_reg_ratio":"Recently registered ratio",
        "p1_ratio":        "P1-priority candidate ratio",
        "changes_score":   "Recent infrastructure changes",
    }

    for key, weight in EXPOSURE_WEIGHTS.items():
        value = signal_values[key]
        contribution = value * weight
        raw_total += contribution
        signals.append({
            "signal":       key,
            "label":        signal_labels[key],
            "raw_value":    value,
            "weight":       weight,
            "contribution": round(contribution, 2),
        })

    score = max(0, min(100, round(raw_total)))

    return {
        "score":   score,
        "level":   _exposure_level(score),
        "signals": signals,
        "summary": {
            "total_candidates": total_candidates,
            "resolving_count":  resolving_count,
            "high_risk_count":  high_risk_count,
            "critical_count":   critical_count,
            "mx_count":         mx_count,
            "recent_reg_count": recent_reg_count,
            "p1_count":         p1_count,
            "recent_changes":   recent_changes,
        },
    }
