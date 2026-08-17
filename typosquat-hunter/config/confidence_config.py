"""
Confidence Level Configuration
================================
Thresholds and rules for computing Confidence Level.

Confidence answers: "How complete and reliable is the evidence behind the
assessment?"  It is separate from Risk Score.

Levels: Low | Medium | High

Methodology
-----------
Each evidence source that was successfully collected contributes one point.
The total available points vary by what was attempted.

Evidence sources and their point values:
  dns_completed       1  (DNS lookup finished without error)
  mx_completed        1  (MX query finished)
  rdap_available      2  (RDAP data retrieved, not just attempted)
  reg_age_available   1  (Registration date was parseable)
  tls_completed       1  (TLS handshake attempted, result captured)

Maximum raw score = 6.

Thresholds:
  score >= HIGH_THRESHOLD  → High
  score >= MED_THRESHOLD   → Medium
  else                     → Low
"""

# Evidence source weights
EVIDENCE_WEIGHTS: dict = {
    "dns_completed":     1,
    "mx_completed":      1,
    "rdap_available":    2,
    "reg_age_available": 1,
    "tls_completed":     1,
}

MAX_EVIDENCE_SCORE: int = sum(EVIDENCE_WEIGHTS.values())  # 6

HIGH_THRESHOLD: int = 5   # 5–6 → High
MED_THRESHOLD:  int = 3   # 3–4 → Medium
                           # 0–2 → Low

# Human-readable labels
CONFIDENCE_LABELS: dict = {
    "High":   "High — Multiple enrichment sources confirmed",
    "Medium": "Medium — Partial evidence available",
    "Low":    "Low — Limited evidence; assessment may be incomplete",
}
