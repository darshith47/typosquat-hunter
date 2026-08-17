"""
Automated Incident Response & Recommendations Engine
===================================================
Generates contextual threat explanations, business impact evaluations,
SOC response workflows, and DNS sinkhole / blocklist rules for risky candidates.
"""

from __future__ import annotations

from typing import Dict, Any, List


def generate_recommendations(domain: str, risk_level: str, dns_data: dict, tls_data: dict, rdap_data: dict) -> dict[str, Any]:
    """
    Generate SOC recommendations and mitigation playbooks for a candidate domain.
    """
    why_dangerous = []
    business_impact = ""
    soc_actions = []
    blocking_suggestions = []

    has_dns = dns_data.get("resolves", False)
    has_mx = bool(dns_data.get("mx_records"))
    has_tls = tls_data.get("has_tls", False)

    if has_dns:
        why_dangerous.append("Domain resolves to an active IP address, hosting accessible infrastructure.")
    if has_mx:
        why_dangerous.append("Mail Exchange (MX) records configured; domain is capable of receiving/sending phishing emails.")
    if has_tls:
        why_dangerous.append("TLS certificate issued; enables green-padlock browser trust for credential harvesting.")

    if not why_dangerous:
        why_dangerous.append("Domain registered for defensive squatting or parked state; active monitoring required.")

    # Business Impact
    if risk_level in ["Critical", "High"]:
        business_impact = (
            "CRITICAL BRAND IMPERSONATION RISK: Potential for credential theft, customer phishing, "
            "email spoofing, and severe brand reputational damage."
        )
    elif risk_level == "Medium":
        business_impact = (
            "MODERATE RISK: Domain exhibits active setup patterns that could be weaponized in future phishing campaigns."
        )
    else:
        business_impact = (
            "LOW RISK: Passive candidate domain with minimal immediate operational threat."
        )

    # SOC Response Workflow
    if risk_level in ["Critical", "High"]:
        soc_actions.append("1. Add domain to internal Security Information and Event Management (SIEM) blocklist.")
        soc_actions.append("2. Initiate formal Registrar Takedown Request via Registrar Abuse Contact.")
        soc_actions.append("3. Block outbound web and email traffic at perimeter Firewall / Secure Web Gateway.")
        soc_actions.append("4. Issue Threat Advisory to Internal Brand Protection and Security Operations Team.")
    else:
        soc_actions.append("1. Flag domain for automated 24/7 delta change tracking.")
        soc_actions.append("2. Add domain to watchlists for upcoming WHOIS and DNS changes.")

    # Blocking Rules
    if has_dns:
        for ip in dns_data.get("ip_addresses", []):
            blocking_suggestions.append(f"Firewall Rule: DENY ALL OUTBOUND TO {ip}")
    blocking_suggestions.append(f"DNS Response Policy Zone (RPZ): {domain} CNAME .")
    blocking_suggestions.append(f"Email Gateway Block: Deny all emails from @{domain}")

    return {
        "why_dangerous": why_dangerous,
        "business_impact": business_impact,
        "soc_actions": soc_actions,
        "blocking_suggestions": blocking_suggestions
    }
