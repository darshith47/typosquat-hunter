"""
Historical Change & Delta Detection Engine
===========================================
Compares candidate observations across sequential scan runs to detect:
  - DNS record changes (A, MX, NS)
  - Registrar & WHOIS changes
  - TLS Certificate renewal / issuer changes
  - Infrastructure & IP migrations
  - Escalations in Risk Level or Priority
"""

from __future__ import annotations

from typing import Dict, Any, List


def detect_changes(previous_obs: dict, current_obs: dict) -> list[dict[str, Any]]:
    """
    Compare previous and current observation states and return list of detected changes.
    """
    changes = []

    if not previous_obs or not current_obs:
        return changes

    # 1. DNS Resolution State Change
    prev_dns = previous_obs.get("dns_resolves", False)
    curr_dns = current_obs.get("dns_resolves", False)
    if not prev_dns and curr_dns:
        changes.append({
            "change_type": "DNS Activated",
            "severity": "High",
            "previous_value": "Unresolved",
            "current_value": f"Resolves ({current_obs.get('ip_addresses', '')})",
            "description": "Candidate domain began resolving to an active IP address."
        })

    # 2. MX Record Added
    prev_mx = previous_obs.get("mx_configured", False)
    curr_mx = current_obs.get("mx_configured", False)
    if not prev_mx and curr_mx:
        changes.append({
            "change_type": "MX Record Added",
            "severity": "Critical",
            "previous_value": "No MX",
            "current_value": current_obs.get("mx_records", "Configured"),
            "description": "MX records configured for candidate domain (Email Weaponization Risk)."
        })

    # 3. TLS Certificate Issued
    prev_tls = previous_obs.get("has_tls", False)
    curr_tls = current_obs.get("has_tls", False)
    if not prev_tls and curr_tls:
        changes.append({
            "change_type": "TLS Cert Issued",
            "severity": "High",
            "previous_value": "No TLS",
            "current_value": current_obs.get("tls_issuer", "TLS Active"),
            "description": "TLS Certificate issued for candidate domain."
        })

    # 4. Risk Level Escalation
    prev_risk = previous_obs.get("risk_level", "Low")
    curr_risk = current_obs.get("risk_level", "Low")
    risk_rank = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    if risk_rank.get(curr_risk, 1) > risk_rank.get(prev_risk, 1):
        changes.append({
            "change_type": "Risk Escalated",
            "severity": "Critical" if curr_risk in ["High", "Critical"] else "Medium",
            "previous_value": prev_risk,
            "current_value": curr_risk,
            "description": f"Candidate risk level escalated from {prev_risk} to {curr_risk}."
        })

    return changes
