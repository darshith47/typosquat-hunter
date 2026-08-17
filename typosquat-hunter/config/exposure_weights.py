"""
Brand Exposure Score Configuration
====================================
Formula and weights for the Brand Exposure Score (0–100).

Brand Exposure answers: "How significant is the overall lookalike-domain
exposure around a monitored target?"

This is NOT the same as an individual candidate's Risk Score.

Methodology
-----------
The Brand Exposure Score summarizes the exposure landscape across ALL candidates
for a given target.  It is computed from normalised signals to prevent score
inflation from simply generating more permutations.

Signals (all normalised before weighting):
  1. Critical candidate ratio  (critical_count / total_candidates)
  2. High-risk candidate ratio (high_risk_count / total_candidates)
  3. Resolving candidate ratio (resolving_count / total_candidates)
  4. MX-enabled ratio          (mx_count / total_candidates)
  5. Recently registered ratio (recent_reg_count / total_candidates, 30-day window)
  6. P1 ratio                  (p1_count / total_candidates)
  7. Recent infrastructure changes count (capped before weighting)

Score = sum(signal_ratio * weight) for each signal, clamped to [0, 100].
Weights sum to 100.

Exposure Levels
---------------
  0–29   Low
  30–59  Moderate
  60–79  High
  80–100 Critical
"""

# Signal weights (must sum to 100 for clean interpretation)
EXPOSURE_WEIGHTS: dict = {
    "critical_ratio":      30,   # Proportion of candidates rated Critical
    "high_risk_ratio":     20,   # Proportion rated High
    "resolving_ratio":     15,   # Proportion that resolve (DNS active)
    "mx_ratio":            15,   # Proportion with MX configured
    "recent_reg_ratio":    10,   # Proportion registered in last 30 days
    "p1_ratio":             5,   # Proportion assessed as P1
    "changes_score":        5,   # Normalised count of recent infrastructure changes
}

assert sum(EXPOSURE_WEIGHTS.values()) == 100, "Exposure weights must sum to 100"

# Recent registration window (days)
RECENT_REG_DAYS: int = 30

# Cap for infrastructure changes count before normalisation.
# Changes above this cap are treated as the cap value.
MAX_CHANGES_CAP: int = 20

# Exposure level thresholds
EXPOSURE_LEVELS: dict = {
    "Critical": (80, 100),
    "High":     (60,  79),
    "Moderate": (30,  59),
    "Low":      (0,   29),
}
