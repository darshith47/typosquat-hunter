"""
TLS & Certificate Intelligence Engine
=====================================
Performs TLS handshakes on port 443, extracts certificate details, cipher suites,
protocol versions, self-signed status, and identifies weak cryptographic algorithms.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, Any, Optional

_TIMEOUT = 5.0  # seconds


def _parse_cert_date(date_str: str) -> Optional[datetime]:
    """Parse SSL certificate date format: 'Jul 28 00:00:00 2026 GMT'"""
    if not date_str:
        return None
    try:
        dt = datetime.strptime(date_str.strip(), "%b %d %H:%M:%S %Y %Z")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def check_tls(domain: str) -> dict[str, Any]:
    """
    Attempts a TLS connection to domain:443 and extracts certificate & cipher metadata.
    Returns:
    {
      "has_tls": bool,
      "issuer": str,
      "subject": str,
      "not_before": str,
      "not_after": str,
      "days_until_expiry": int | None,
      "san_domains": list[str],
      "serial_number": str,
      "cipher_suite": str,
      "protocol": str,
      "is_self_signed": bool,
      "weak_algorithms": list[str],
      "error": str | None
    }
    """
    result: dict[str, Any] = {
        "has_tls": False,
        "issuer": "",
        "subject": "",
        "not_before": "",
        "not_after": "",
        "days_until_expiry": None,
        "san_domains": [],
        "serial_number": "",
        "cipher_suite": "",
        "protocol": "",
        "is_self_signed": False,
        "weak_algorithms": [],
        "error": None,
    }

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Allow inspecting self-signed or invalid certs

    try:
        with socket.create_connection((domain, 443), timeout=_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                cipher = ssock.cipher()
                protocol = ssock.version()

                if cipher:
                    result["cipher_suite"] = f"{cipher[0]} ({cipher[1]})"
                if protocol:
                    result["protocol"] = protocol

                if cert:
                    result["has_tls"] = True
                    
                    # Extract Issuer
                    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                    issuer_org = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown"
                    result["issuer"] = issuer_org

                    # Extract Subject
                    subject_dict = dict(x[0] for x in cert.get("subject", ()))
                    subject_cn = subject_dict.get("commonName") or "Unknown"
                    result["subject"] = subject_cn

                    # Check if self-signed
                    if issuer_org == subject_cn or issuer_dict == subject_dict:
                        result["is_self_signed"] = True

                    # Dates & Expiry
                    not_before = cert.get("notBefore", "")
                    not_after = cert.get("notAfter", "")
                    result["not_before"] = not_before
                    result["not_after"] = not_after

                    dt_after = _parse_cert_date(not_after)
                    if dt_after:
                        now = datetime.now(timezone.utc)
                        delta = (dt_after - now).days
                        result["days_until_expiry"] = delta
                        if delta < 0:
                            result["weak_algorithms"].append("Expired Certificate")

                    # SANs
                    sans = []
                    for item in cert.get("subjectAltName", ()):
                        if item[0].lower() == "dns":
                            sans.append(item[1])
                    result["san_domains"] = sans

                    # Serial Number
                    result["serial_number"] = str(cert.get("serialNumber", ""))

                    # Weak algorithm checks
                    if protocol in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
                        result["weak_algorithms"].append(f"Deprecated Protocol ({protocol})")
                    if cipher and ("RC4" in cipher[0] or "DES" in cipher[0] or "3DES" in cipher[0] or "MD5" in cipher[0]):
                        result["weak_algorithms"].append(f"Weak Cipher ({cipher[0]})")

    except Exception as e:
        result["error"] = str(e)

    return result
