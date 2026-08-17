"""
Priority Assignment Engine
==========================
Assigns SOC Priority (P1, P2, P3, P4) based on risk level and active threat vectors.
"""

from __future__ import annotations

from typing import Dict, Any


def compute_priority(risk_level: str, dns_data: dict) -> dict[str, Any]:
    has_mx = bool(dns_data.get("mx_records"))
    has_dns = dns_data.get("resolves", False)

    if risk_level == "Critical" or (risk_level == "High" and has_mx):
        priority = "P1"
        rationale = "Immediate SOC Intervention: Critical risk candidate with active infrastructure/MX capability."
    elif risk_level == "High" or (risk_level == "Medium" and has_dns):
        priority = "P2"
        rationale = "High Priority: Candidate exhibits active resolving infrastructure."
    elif risk_level == "Medium":
        priority = "P3"
        rationale = "Moderate Priority: Registered candidate under passive observation."
    else:
        priority = "P4"
        rationale = "Low Priority: Informational candidate."

    return {
        "priority": priority,
        "rationale": rationale
    }
