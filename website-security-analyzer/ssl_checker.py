"""
ssl_checker.py - SSL/TLS Certificate inspection module.
Extracts certificate issuer, issue/expiration dates, and remaining validity period.
Defensive Website Security Analyzer project.
"""

import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, Any


def get_ssl_certificate_info(hostname: str, port: int = 443, timeout: int = 5) -> Dict[str, Any]:
    """
    Connects to the server over SSL/TLS and extracts public certificate details.

    Args:
        hostname (str): The target website hostname.
        port (int): SSL port, default 443.
        timeout (int): Socket timeout in seconds.

    Returns:
        Dict[str, Any]: Certificate details including issuer, expiry, days remaining, and status.
    """
    context = ssl.create_default_context()
    
    result: Dict[str, Any] = {
        "has_ssl": False,
        "issuer": "N/A",
        "subject": "N/A",
        "issued_date": "N/A",
        "expiration_date": "N/A",
        "days_remaining": 0,
        "is_expired": False,
        "version": "N/A",
        "serial_number": "N/A",
        "error": None
    }

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

                if not cert:
                    result["error"] = "No SSL certificate returned by server."
                    return result

                result["has_ssl"] = True

                # Parse Issuer
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                issuer_org = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown Issuer"
                result["issuer"] = issuer_org

                # Parse Subject / Common Name
                subject_dict = dict(x[0] for x in cert.get("subject", []))
                subject_cn = subject_dict.get("commonName", hostname)
                result["subject"] = subject_cn

                # Parse Certificate Version & Serial Number
                result["version"] = cert.get("version", "N/A")
                result["serial_number"] = str(cert.get("serialNumber", "N/A"))

                # Parse Expiration Date ("notAfter" format: 'May 25 23:59:59 2026 GMT')
                not_after_str = cert.get("notAfter")
                if not_after_str:
                    exp_date = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    
                    result["expiration_date"] = exp_date.strftime("%Y-%m-%d %H:%M:%S UTC")
                    days_remaining = (exp_date - now).days
                    result["days_remaining"] = days_remaining
                    result["is_expired"] = days_remaining < 0

                # Parse Issue Date ("notBefore")
                not_before_str = cert.get("notBefore")
                if not_before_str:
                    issue_dt = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    result["issued_date"] = issue_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

                return result

    except ssl.SSLCertVerificationError as e:
        result["error"] = f"SSL Certificate Verification Failed: {e.verify_message}"
        return result
    except ssl.SSLError as e:
        result["error"] = f"SSL Handshake Error: {str(e)}"
        return result
    except (socket.timeout, ConnectionRefusedError, socket.gaierror, OSError) as e:
        result["error"] = f"Connection error while fetching SSL certificate: {str(e)}"
        return result
    except Exception as e:
        result["error"] = f"Unexpected error checking SSL certificate: {str(e)}"
        return result
