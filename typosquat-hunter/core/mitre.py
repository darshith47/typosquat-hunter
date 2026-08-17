"""
MITRE ATT&CK Intelligence Mapping Engine
==========================================
Maps candidate domain indicators and threat telemetry to the MITRE ATT&CK framework.
"""

from __future__ import annotations

from typing import Dict, Any, List

MITRE_TECHNIQUES = {
    "T1583.001": {
        "name": "Resource Development: Domains",
        "tactic": "Resource Development",
        "description": "Adversaries acquire domains to establish infrastructure for targeting, phishing, or command and control."
    },
    "T1566.002": {
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries send spearphishing messages containing malicious links pointing to lookalike brand domains."
    },
    "T1608.001": {
        "name": "Stage Capabilities: Upload Malware",
        "tactic": "Resource Development",
        "description": "Adversaries upload malicious payloads or credential harvesting pages onto lookalike web servers."
    },
    "T1584.001": {
        "name": "Compromise Infrastructure: DNS Server",
        "tactic": "Resource Development",
        "description": "Adversaries compromise or configure DNS records to route victims to malicious infrastructure."
    }
}


def get_mitre_mapping(dns_data: dict, tls_data: dict, risk_level: str) -> list[dict[str, str]]:
    """
    Generate MITRE ATT&CK mappings based on candidate domain evidence.
    """
    mappings = []

    # Domain Acquisition (Always relevant for typosquatted candidates)
    t1583 = MITRE_TECHNIQUES["T1583.001"].copy()
    t1583["id"] = "T1583.001"
    mappings.append(t1583)

    # Phishing / Spearphishing Link
    if dns_data.get("resolves") or risk_level in ["High", "Critical"]:
        t1566 = MITRE_TECHNIQUES["T1566.002"].copy()
        t1566["id"] = "T1566.002"
        mappings.append(t1566)

    # Malicious DNS Infrastructure
    if dns_data.get("mx_records") or dns_data.get("ip_addresses"):
        t1584 = MITRE_TECHNIQUES["T1584.001"].copy()
        t1584["id"] = "T1584.001"
        mappings.append(t1584)

    # Capability Staging
    if tls_data.get("has_tls"):
        t1608 = MITRE_TECHNIQUES["T1608.001"].copy()
        t1608["id"] = "T1608.001"
        mappings.append(t1608)

    return mappings
