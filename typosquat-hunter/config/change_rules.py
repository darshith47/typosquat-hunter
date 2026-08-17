"""
Change Detection Rules
=======================
Rules for classifying detected changes and their severity.

Change Severity Levels
-----------------------
  High         — Significant infrastructure activation (MX, DNS on critical domain)
  Medium       — Meaningful infrastructure change (DNS activation, IP change)
  Low          — Minor change (NS change, TLS metadata update)
  Informational — Cosmetic or non-threatening change

Rules
-----
Each rule maps a change_type to a default severity.
Context (e.g., high similarity score) can escalate severity at runtime.
"""

# Default severity by change type
CHANGE_SEVERITY: dict = {
    # DNS
    "dns_activated":          "Medium",   # Domain started resolving
    "dns_deactivated":        "Low",      # Domain stopped resolving
    "ip_changed":             "Medium",   # A/AAAA records changed
    "ip_added":               "Medium",   # New IP added
    "ip_removed":             "Low",      # IP removed

    # MX
    "mx_added":               "High",     # MX records newly configured
    "mx_removed":             "Low",      # MX records removed

    # Nameservers
    "ns_changed":             "Low",      # Nameservers changed
    "ns_added":               "Low",
    "ns_removed":             "Low",

    # TLS
    "tls_appeared":           "Low",      # TLS certificate newly detected
    "tls_changed":            "Informational",   # Cert renewed/updated
    "tls_disappeared":        "Low",

    # RDAP
    "rdap_appeared":          "Low",      # RDAP data now available
    "rdap_registrar_changed": "Informational",

    # Risk
    "risk_increased":         "Medium",   # Risk level went up
    "risk_decreased":         "Informational",

    # Catch-all
    "other":                  "Informational",
}

# Context-based severity escalation rules.
# If similarity >= threshold, escalate mx_added from High → (still High, already max shown)
# Currently: if similarity >= 85 and change is mx_added → mark critical context.
HIGH_SIMILARITY_ESCALATION_THRESHOLD: int = 85

# Severity ordering (for sorting/comparison)
SEVERITY_ORDER: dict = {
    "High":          3,
    "Medium":        2,
    "Low":           1,
    "Informational": 0,
}

# Change types that should appear in the SOC Overview "Recent Changes" widget
SOC_NOTABLE_CHANGE_TYPES: list = [
    "dns_activated",
    "mx_added",
    "ip_changed",
    "tls_appeared",
    "risk_increased",
]
