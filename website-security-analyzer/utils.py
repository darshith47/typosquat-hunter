"""
utils.py - Utility functions for URL validation, domain extraction, and helper routines.
Defensive Website Security Analyzer project.
"""

import socket
import time
from typing import Dict, Any, Tuple
from urllib.parse import urlparse


def validate_and_normalize_url(raw_url: str) -> Tuple[bool, Dict[str, Any]]:
    """
    Validates and normalizes an input URL string.

    Args:
        raw_url (str): The raw URL entered by the user.

    Returns:
        Tuple[bool, Dict[str, Any]]: (is_valid, info_dict_or_error)
    """
    if not raw_url or not isinstance(raw_url, str):
        return False, {"error": "URL input cannot be empty."}

    cleaned_url = raw_url.strip()

    # Prepend scheme if missing
    if not cleaned_url.startswith(("http://", "https://")):
        cleaned_url = "https://" + cleaned_url

    try:
        parsed = urlparse(cleaned_url)
        hostname = parsed.hostname

        if not hostname:
            return False, {"error": "Could not extract a valid hostname from URL."}

        # Check for invalid hostnames like 'localhost' IP checks if needed, but allow standard domains
        if "." not in hostname and hostname != "localhost":
            return False, {"error": f"Invalid domain name: '{hostname}'. Must contain a top-level domain."}

        scheme = parsed.scheme.lower()
        port = parsed.port if parsed.port else (443 if scheme == "https" else 80)
        path = parsed.path if parsed.path else "/"

        normalized_url = f"{scheme}://{hostname}"
        if parsed.port:
            normalized_url += f":{parsed.port}"
        normalized_url += path

        return True, {
            "raw_url": raw_url,
            "normalized_url": normalized_url,
            "scheme": scheme,
            "hostname": hostname,
            "port": port,
            "path": path,
            "domain": hostname
        }

    except Exception as e:
        return False, {"error": f"URL parsing error: {str(e)}"}


def check_domain_reachability(hostname: str, port: int = 443, timeout: int = 5) -> Tuple[bool, str]:
    """
    Checks if the domain IP can be resolved and connected to via socket.

    Args:
        hostname (str): Domain hostname to test.
        port (int): Port to check (default 443).
        timeout (int): Timeout in seconds.

    Returns:
        Tuple[bool, str]: (is_reachable, detail_message)
    """
    try:
        ip = socket.gethostbyname(hostname)
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.close()
        return True, f"Reachable via IP {ip}"
    except socket.gaierror:
        # Fallback to port 80 if port 443 fails
        if port == 443:
            return check_domain_reachability(hostname, port=80, timeout=timeout)
        return False, f"DNS resolution failed for hostname '{hostname}'."
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        if port == 443:
            return check_domain_reachability(hostname, port=80, timeout=timeout)
        return False, f"Could not connect to {hostname}:{port} ({str(e)})."


def measure_response_time_ms(start_time: float) -> float:
    """
    Calculates elapsed time in milliseconds from a starting timestamp.
    """
    return round((time.time() - start_time) * 1000, 2)
