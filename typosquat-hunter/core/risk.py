"""
Risk Scoring Engine
===================
Calculates weighted risk scores (0 to 100) and risk levels (Critical, High, Medium, Low).
Explains every score with clear factor breakdowns and evidence coverage.
"""

from __future__ import annotations

from typing import Dict, Any, List


def compute_risk(dns_data: dict, rdap_data: dict, tls_data: dict, similarity_score: int, threat_intel: dict | None = None) -> dict[str, Any]:
    """
    Calculate composite risk score (0-100), risk level, and evidence breakdown.
    """
    score = 0
    factors = []

    # 1. Similarity Weight (Max 30)
    sim_points = int(similarity_score * 0.30)
    score += sim_points
    factors.append(f"Similarity Score Contribution ({similarity_score}/100 → +{sim_points} pts)")

    # 2. DNS Resolution & IP Active (Max 25)
    if dns_data.get("resolves"):
        score += 15
        factors.append("Active Infrastructure / Resolving IP (+15 pts)")
        if dns_data.get("ip_addresses"):
            score += 10
            factors.append(f"Public IP Assignment ({len(dns_data['ip_addresses'])} IPs → +10 pts)")

    # 3. Mail Server Configuration (Max 20)
    if dns_data.get("mx_records"):
        score += 20
        factors.append("MX Records Configured (Active Email Capability → +20 pts)")

    # 4. TLS Certificate Presence (Max 15)
    if tls_data.get("has_tls"):
        score += 10
        factors.append("Active TLS Certificate (+10 pts)")
        if tls_data.get("is_self_signed"):
            score += 5
            factors.append("Self-Signed Certificate Detected (+5 pts)")

    # 5. Threat Intelligence Verdicts (Max 10)
    if threat_intel and threat_intel.get("global_verdict") in ["Malicious", "Suspicious"]:
        score += 10
        factors.append(f"Threat Intelligence Flagged ({threat_intel['global_verdict']} → +10 pts)")

    # Cap score at 100
    final_score = min(100, score)

    # Determine Risk Level
    if final_score >= 80:
        level = "Critical"
    elif final_score >= 60:
        level = "High"
    elif final_score >= 35:
        level = "Medium"
    else:
        level = "Low"

    return {
        "score": final_score,
        "level": level,
        "factors": factors
    }
