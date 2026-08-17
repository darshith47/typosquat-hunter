"""
Infrastructure & GeoIP Intelligence Engine
============================================
Analyzes resolving IP addresses to detect ASN, GeoIP location, Cloud Providers,
CDN/WAF presence, reverse DNS, shared hosting indicators, and open ports.
"""

from __future__ import annotations

import socket
import json
from typing import Dict, Any, List, Optional
from urllib.request import urlopen, Request

_TIMEOUT = 4.0  # seconds

CLOUD_PROVIDERS = {
    "amazonaws.com": "Amazon Web Services (AWS)",
    "cloudfront.net": "AWS CloudFront CDN",
    "googleusercontent.com": "Google Cloud Platform (GCP)",
    "azure.com": "Microsoft Azure",
    "cloudflare.com": "Cloudflare CDN / WAF",
    "digitalocean.com": "DigitalOcean",
    "linode.com": "Akamai / Linode",
    "hetzner.de": "Hetzner Online",
    "ovh.net": "OVHcloud",
}

COMMON_PORTS = [80, 443, 8080, 8443, 22, 25, 21]


def analyze_infrastructure(ip_addresses: list[str]) -> dict[str, Any]:
    """
    Analyze resolving IP addresses for ASN, GeoIP, Cloud Provider, CDN, and open ports.
    """
    result: dict[str, Any] = {
        "primary_ip": ip_addresses[0] if ip_addresses else "Unresolved",
        "asn": "AS-UNKNOWN",
        "hosting_provider": "Unknown Hosting",
        "country": "Unknown",
        "country_code": "XX",
        "cloud_provider": "Bare Metal / On-Premise",
        "is_shared_hosting": False,
        "ptr_record": "",
        "open_ports": [],
        "cdn_waf": "None Detected",
        "technologies": ["Web Server (Port 80/443)"] if ip_addresses else [],
    }

    if not ip_addresses:
        return result

    ip = ip_addresses[0]

    # Reverse DNS lookup
    try:
        ptr, _, _ = socket.gethostbyaddr(ip)
        result["ptr_record"] = ptr.lower()

        for domain_pattern, provider_name in CLOUD_PROVIDERS.items():
            if domain_pattern in ptr.lower():
                result["cloud_provider"] = provider_name
                if "CDN" in provider_name or "Cloudflare" in provider_name:
                    result["cdn_waf"] = provider_name
                break
    except Exception:
        result["ptr_record"] = "No PTR Record"

    # GeoIP lookup via ip-api.com (public rate-limited fallback)
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,isp,org,as"
        req = Request(url, headers={"User-Agent": "TyposquatHunter-ThreatIntel/2.0"})
        with urlopen(req, timeout=_TIMEOUT) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("status") == "success":
                    result["country"] = data.get("country", "Unknown")
                    result["country_code"] = data.get("countryCode", "XX")
                    result["hosting_provider"] = data.get("isp") or data.get("org") or "Unknown"
                    result["asn"] = data.get("as", "AS-UNKNOWN")
    except Exception:
        pass

    # Open port check
    open_ports = []
    for port in COMMON_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=1.5):
                open_ports.append(port)
        except Exception:
            pass

    result["open_ports"] = open_ports
    if len(ip_addresses) > 3 or 8080 in open_ports or 8443 in open_ports:
        result["is_shared_hosting"] = True

    return result
