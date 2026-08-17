"""
Analyst Priority Rules
======================
Decision rules for assigning analyst triage priority (P1–P4).

Priority answers: "How quickly should an analyst investigate this candidate?"

Levels
------
  P1 — Immediate
  P2 — High
  P3 — Medium
  P4 — Low

Priority considers both Risk Score and Confidence.  A high-risk, low-confidence
result is escalated (not suppressed) so analysts can gather additional evidence.

Priority does NOT imply maliciousness.  P1 means "investigate immediately."

Decision Table
--------------
Rules are evaluated in order.  First matching rule wins.

Format: (risk_level, confidence, extra_conditions) → priority
"""

# Priority assignment rules (evaluated in order, first match wins).
# Each rule is a dict with optional keys:
#   risk_level:  "Critical" | "High" | "Medium" | "Low"
#   min_risk:    int (minimum risk score)
#   confidence:  list of acceptable confidence values (any = match all)
#   mx:          True if MX must be present
#   new_dns:     True if DNS must have just activated
#   result:      P1 | P2 | P3 | P4
#   rationale:   str (shown in UI)

PRIORITY_RULES: list = [
    # P1: Critical risk regardless of confidence
    {
        "risk_level": "Critical",
        "confidence": ["High", "Medium", "Low"],
        "result": "P1",
        "rationale": "Critical risk level warrants immediate analyst attention.",
        "recommended_action": (
            "Investigate immediately. Review DNS, MX, RDAP, and TLS evidence. "
            "Validate findings before any enforcement action."
        ),
    },

    # P1: High risk + High confidence + MX active
    {
        "risk_level": "High",
        "confidence": ["High"],
        "mx": True,
        "result": "P1",
        "rationale": "High risk with high confidence and active MX infrastructure.",
        "recommended_action": (
            "Investigate immediately. Active MX suggests potential email impersonation risk. "
            "Validate before enforcement."
        ),
    },

    # P2: High risk + High confidence
    {
        "risk_level": "High",
        "confidence": ["High"],
        "result": "P2",
        "rationale": "High risk with sufficient evidence coverage.",
        "recommended_action": (
            "Review domain registration, infrastructure and available evidence. "
            "Consider escalating to P1 if MX or new infrastructure is confirmed."
        ),
    },

    # P2: High risk + Medium/Low confidence
    {
        "risk_level": "High",
        "confidence": ["Medium", "Low"],
        "result": "P2",
        "rationale": "High risk with limited evidence — gather additional evidence.",
        "recommended_action": (
            "Gather additional evidence to improve confidence. "
            "Review available registration and infrastructure data."
        ),
    },

    # P3: Medium risk + High/Medium confidence
    {
        "risk_level": "Medium",
        "confidence": ["High", "Medium"],
        "result": "P3",
        "rationale": "Medium risk with reasonable evidence coverage.",
        "recommended_action": (
            "Monitor. Review if new infrastructure or MX activation is detected."
        ),
    },

    # P3: Medium risk + Low confidence
    {
        "risk_level": "Medium",
        "confidence": ["Low"],
        "result": "P3",
        "rationale": "Medium risk with limited evidence.",
        "recommended_action": "Retain for future comparison. Re-scan to gather more evidence.",
    },

    # P4: Low risk (any confidence)
    {
        "risk_level": "Low",
        "confidence": ["High", "Medium", "Low"],
        "result": "P4",
        "rationale": "Low risk — retain for baseline comparison.",
        "recommended_action": (
            "Low priority. Retain for future comparison. "
            "No immediate action required."
        ),
    },
]

# Fallback if no rule matches
DEFAULT_PRIORITY: str = "P4"
DEFAULT_RATIONALE: str = "No matching priority rule; defaulting to low priority."
DEFAULT_ACTION: str = "No immediate action required."

PRIORITY_LABELS: dict = {
    "P1": "P1 — Immediate",
    "P2": "P2 — High",
    "P3": "P3 — Medium",
    "P4": "P4 — Low",
}
