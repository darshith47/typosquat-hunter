"""
headers_checker.py - Security Headers, HTTPS Redirection, and Public Configuration Files inspection.
Defensive Website Security Analyzer project.
"""

import time
import requests
from typing import Dict, Any, List
from urllib.parse import urljoin, urlparse

# Standard browser User-Agent header to ensure valid responses from standard web servers
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebsiteSecurityAnalyzer/1.0 (Defensive Audit)"

# Comprehensive explanations for mandatory security headers
SECURITY_HEADERS_METADATA = {
    "Content-Security-Policy": {
        "description": "Restricts resources (scripts, images, stylesheets) that the browser is allowed to load. Helps prevent Cross-Site Scripting (XSS) and data injection attacks.",
        "risk_level": "High"
    },
    "Strict-Transport-Security": {
        "description": "Enforces secure HTTPS connections and prevents SSL stripping / man-in-the-middle attacks.",
        "risk_level": "High"
    },
    "X-Frame-Options": {
        "description": "Controls whether the browser is allowed to render the site inside <frame>, <iframe>, or <object>. Protects against Clickjacking attacks.",
        "risk_level": "Medium"
    },
    "X-Content-Type-Options": {
        "description": "Prevents browsers from MIME-sniffing a response away from the declared content-type (e.g., executing uploaded text as script).",
        "risk_level": "Medium"
    },
    "Referrer-Policy": {
        "description": "Controls how much referrer information (URL path and query string) is sent with requests when navigating away from the page.",
        "risk_level": "Low"
    },
    "Permissions-Policy": {
        "description": "Allows site operators to restrict or disable browser features and APIs (e.g., camera, microphone, geolocation, autoplay).",
        "risk_level": "Low"
    }
}


def check_https_redirect(hostname: str) -> Dict[str, Any]:
    """
    Checks if an unencrypted http:// request automatically redirects to secure https://.

    Args:
        hostname (str): Target domain hostname.

    Returns:
        Dict[str, Any]: Redirection status, status code, and final URL.
    """
    http_url = f"http://{hostname}"
    result = {
        "uses_https": False,
        "redirects_to_https": False,
        "status_code": None,
        "final_url": http_url,
        "redirect_chain": [],
        "error": None
    }

    try:
        response = requests.get(
            http_url,
            headers={"User-Agent": USER_AGENT},
            timeout=8,
            allow_redirects=True
        )

        result["status_code"] = response.status_code
        result["final_url"] = response.url
        result["redirect_chain"] = [r.url for r in response.history]

        if response.url.startswith("https://"):
            result["redirects_to_https"] = True
            result["uses_https"] = True
        elif len(response.history) > 0 and any(r.url.startswith("https://") for r in response.history):
            result["redirects_to_https"] = True
            result["uses_https"] = True

    except requests.RequestException as e:
        result["error"] = f"HTTP check failed: {str(e)}"

    return result


def analyze_security_headers(normalized_url: str) -> Dict[str, Any]:
    """
    Fetches the URL and inspects key HTTP security headers, server info, and response timing.

    Args:
        normalized_url (str): Target website URL.

    Returns:
        Dict[str, Any]: Headers analysis, website information, and HTTP response object.
    """
    start_time = time.time()
    result: Dict[str, Any] = {
        "url": normalized_url,
        "status_code": None,
        "server": "Not Specified",
        "content_type": "Not Specified",
        "response_time_ms": 0,
        "headers_found": {},
        "raw_response_headers": {},
        "raw_response": None,
        "error": None
    }

    try:
        response = requests.get(
            normalized_url,
            headers={"User-Agent": USER_AGENT},
            timeout=10,
            allow_redirects=True
        )

        elapsed_ms = round((time.time() - start_time) * 1000, 2)
        result["response_time_ms"] = elapsed_ms
        result["status_code"] = response.status_code
        result["raw_response"] = response
        
        # Convert response headers to case-insensitive dictionary for inspection
        resp_headers = {k.lower(): v for k, v in response.headers.items()}
        result["raw_response_headers"] = dict(response.headers)

        # Server and Content-Type information
        result["server"] = response.headers.get("Server", "Not Disclosed (Good Practice)")
        result["content_type"] = response.headers.get("Content-Type", "Unknown")

        # Evaluate target security headers
        headers_found = {}
        for header_name, meta in SECURITY_HEADERS_METADATA.items():
            header_lower = header_name.lower()
            present = header_lower in resp_headers
            value = resp_headers.get(header_lower, None)

            headers_found[header_name] = {
                "present": present,
                "value": value if present else "Missing",
                "status": "PASS" if present else "MISSING",
                "description": meta["description"],
                "risk_level": meta["risk_level"]
            }

        result["headers_found"] = headers_found

    except requests.RequestException as e:
        result["error"] = f"Failed to fetch website headers: {str(e)}"

    return result


def check_public_config_files(normalized_url: str) -> Dict[str, Any]:
    """
    Checks if standard public administrative files (robots.txt and sitemap.xml) exist.

    Args:
        normalized_url (str): Target base website URL.

    Returns:
        Dict[str, Any]: Status of robots.txt and sitemap.xml.
    """
    parsed = urlparse(normalized_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    files_to_check = {
        "robots.txt": urljoin(base_url, "/robots.txt"),
        "sitemap.xml": urljoin(base_url, "/sitemap.xml")
    }

    results = {}

    for file_name, file_url in files_to_check.items():
        try:
            resp = requests.get(
                file_url,
                headers={"User-Agent": USER_AGENT},
                timeout=5,
                allow_redirects=True
            )
            found = (resp.status_code == 200 and "html" not in resp.headers.get("Content-Type", "").lower())
            
            results[file_name] = {
                "found": found,
                "url": file_url,
                "status_code": resp.status_code,
                "content_type": resp.headers.get("Content-Type", "Unknown")
            }
        except requests.RequestException:
            results[file_name] = {
                "found": False,
                "url": file_url,
                "status_code": None,
                "content_type": "Connection Failed"
            }

    return results
