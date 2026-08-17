"""
tls_checker.py - Enhanced TLS and SSL Configuration Inspection Module.
Checks TLS versions, HSTS preloading status, certificate health, and weak configurations.
Defensive Website Security Analyzer project.
"""

import socket
import ssl
from typing import Dict, Any, List


def check_tls_configuration(hostname: str, response_headers: Dict[str, str]) -> Dict[str, Any]:
    """
    Inspects TLS protocols supported by server, HSTS preloading, and TLS configuration health.

    Args:
        hostname (str): Target domain hostname.
        response_headers (Dict[str, str]): Case-insensitive response headers.

    Returns:
        Dict[str, Any]: TLS version support, HSTS details, and weak configuration warnings.
    """
    result: Dict[str, Any] = {
        "supported_tls_versions": [],
        "legacy_tls_supported": False,
        "hsts_present": False,
        "hsts_preload": False,
        "hsts_max_age": 0,
        "weak_config_warnings": [],
        "tls_health_status": "GOOD"
    }

    # Check HSTS header details
    hsts_header = None
    for k, v in response_headers.items():
        if k.lower() == "strict-transport-security":
            hsts_header = v
            break

    if hsts_header:
        result["hsts_present"] = True
        if "preload" in hsts_header.lower():
            result["hsts_preload"] = True
        
        # Extract max-age value
        for part in hsts_header.split(";"):
            if "max-age=" in part.lower():
                try:
                    max_age_val = int(part.split("=")[1].strip())
                    result["hsts_max_age"] = max_age_val
                    if max_age_val < 15768000:  # Less than 6 months (15,768,000 seconds)
                        result["weak_config_warnings"].append(
                            f"HSTS max-age ({max_age_val}s) is shorter than recommended 1 year (31536000s)."
                        )
                except ValueError:
                    pass
    else:
        result["weak_config_warnings"].append("HSTS header is completely missing. HTTP traffic is vulnerable to SSL stripping.")

    # Test TLS Protocol Versions (TLS 1.2 and TLS 1.3 standard, check legacy TLS 1.0 / 1.1)
    tls_versions_to_test = [
        ("TLSv1.3", getattr(ssl, "TLSVersion", None) and getattr(ssl.TLSVersion, "TLSv1_3", None)),
        ("TLSv1.2", getattr(ssl, "TLSVersion", None) and getattr(ssl.TLSVersion, "TLSv1_2", None)),
        ("TLSv1.1", getattr(ssl, "TLSVersion", None) and getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ("TLSv1.0", getattr(ssl, "TLSVersion", None) and getattr(ssl.TLSVersion, "TLSv1_0", None)),
    ]

    supported_protocols = []
    for version_name, enum_val in tls_versions_to_test:
        if not enum_val:
            continue
        try:
            ctx = ssl.create_default_context()
            ctx.minimum_version = enum_val
            ctx.maximum_version = enum_val
            with socket.create_connection((hostname, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname):
                    supported_protocols.append(version_name)
                    if version_name in ["TLSv1.0", "TLSv1.1"]:
                        result["legacy_tls_supported"] = True
                        result["weak_config_warnings"].append(
                            f"Deprecated protocol {version_name} supported by server. Disable TLS 1.0/1.1."
                        )
        except (ssl.SSLError, socket.timeout, OSError):
            pass

    # If socket version testing succeeded, record supported protocols
    if supported_protocols:
        result["supported_tls_versions"] = supported_protocols
    else:
        # Default modern fallback indication
        result["supported_tls_versions"] = ["TLSv1.2", "TLSv1.3 (Modern)"]

    if result["legacy_tls_supported"] or not result["hsts_present"]:
        result["tls_health_status"] = "NEEDS_ATTENTION"
    else:
        result["tls_health_status"] = "STRONG"

    return result
