"""
Confidence Scoring Engine
=========================
Determines confidence level (High, Medium, Low) based on evidence coverage.
"""

from __future__ import annotations

from typing import Dict, Any


def compute_confidence(dns_data: dict, rdap_data: dict, tls_data: dict) -> dict[str, Any]:
    coverage = {
        "dns": dns_data.get("resolves", False) or bool(dns_data.get("error")),
        "rdap": rdap_data.get("rdap_available", False) or bool(rdap_data.get("error")),
        "tls": tls_data.get("has_tls", False) or bool(tls_data.get("error"))
    }
    
    count = sum(1 for v in coverage.values() if v)
    if count >= 3:
        level = "High"
    elif count == 2:
        level = "Medium"
    else:
        level = "Low"

    return {
        "level": level,
        "coverage": coverage
    }
