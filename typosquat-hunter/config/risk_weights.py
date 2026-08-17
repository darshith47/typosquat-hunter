"""
Risk Score Configuration
========================
All weights for the Risk Score (0–100).

Risk measures how strongly the observed metadata suggests a lookalike domain
deserves investigation.  It is separate from Similarity.

Methodology
-----------
Risk Score = sum of all applicable factor contributions, clamped to [0, 100].

Each factor has a MAX_POINTS value.  The actual contribution is either the
full MAX_POINTS (boolean signals) or a proportional fraction (continuous
signals such as similarity level or registration age).

Risk Levels
-----------
  0–29   Low
  30–59  Medium
  60–79  High
  80–100 Critical

All constants are defined here.  Import them everywhere else.
"""

# ---------------------------------------------------------------------------
# Risk level thresholds
# ---------------------------------------------------------------------------
RISK_LEVELS: dict = {
    "Critical": (80, 100),
    "High":     (60,  79),
    "Medium":   (30,  59),
    "Low":      (0,   29),
}

# ---------------------------------------------------------------------------
# Factor weights
# Each entry is: factor_key → { "max": int, "description": str }
# max: maximum points this factor can contribute to the risk score.
# ---------------------------------------------------------------------------

FACTOR_WEIGHTS: dict = {

    # --- Similarity contribution (continuous) ---
    # Contribution scales with similarity score.
    # similarity >= 85 → full 25 pts; 70–84 → 18; 50–69 → 10; else 0
    "similarity": {
        "max": 25,
        "description": "Candidate domain visual similarity to target",
        "tiers": [
            (85, 25),   # (min_similarity, points)
            (70, 18),
            (50, 10),
            (0,   0),
        ],
    },

    # --- Registration age (continuous) ---
    # Very recent registrations are more suspicious.
    # age_days <= 7   → 20 pts
    # age_days <= 30  → 15 pts
    # age_days <= 90  → 8 pts
    # age_days <= 365 → 3 pts
    # older or unknown → 0 pts
    "registration_age": {
        "max": 20,
        "description": "Domain registration recency",
        "tiers": [
            (7,   20),  # (max_age_days, points)
            (30,  15),
            (90,   8),
            (365,  3),
        ],
    },

    # --- MX records present (boolean) ---
    "mx_configured": {
        "max": 15,
        "description": "MX records configured (email infrastructure active)",
    },

    # --- Mutation technique (additive bonus) ---
    "homoglyph_technique": {
        "max": 10,
        "description": "Homoglyph or visually deceptive character substitution",
    },

    # --- DNS resolution (boolean) ---
    "dns_resolves": {
        "max": 10,
        "description": "Domain resolves to an IP address",
    },

    # --- TLS certificate present (boolean) ---
    "tls_present": {
        "max": 6,
        "description": "TLS certificate detected on port 443",
    },

    # --- Nameserver change since last scan (boolean) ---
    "nameserver_change": {
        "max": 5,
        "description": "Nameserver change detected since last observation",
    },

    # --- RDAP data available (informational — no direct risk addition) ---
    # RDAP itself does not add risk but enables other factors (age, registrar).
    # Listed for transparency in evidence display.
    "rdap_available": {
        "max": 0,
        "description": "RDAP registration data retrieved",
    },
}

# ---------------------------------------------------------------------------
# Export filter defaults (for IOC export page)
# ---------------------------------------------------------------------------

# Default definition of "Suspicious Only" export filter.
# Analyst can override in the UI; this is just the default.
SUSPICIOUS_EXPORT_MIN_RISK: int = 60
SUSPICIOUS_EXPORT_STATUSES: list = ["Suspicious", "Confirmed Threat", "Investigating"]
