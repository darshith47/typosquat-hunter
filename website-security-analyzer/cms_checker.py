"""
cms_checker.py - Content Management System (CMS) Exposure Detection Module.
Detects WordPress, Drupal, and Joomla installations and publicly exposed CMS paths.
Defensive Website Security Analyzer project.
"""

from typing import Dict, Any, List
from urllib.parse import urljoin, urlparse
import requests

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebsiteSecurityAnalyzer/2.0 (Defensive Audit)"


def check_cms_exposure(normalized_url: str) -> Dict[str, Any]:
    """
    Checks for public CMS endpoints (WordPress REST API, Drupal Core docs, Joomla Admin).

    Args:
        normalized_url (str): Base target URL.

    Returns:
        Dict[str, Any]: Identified CMS, exposed paths, and security risk assessment.
    """
    parsed = urlparse(normalized_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    cms_endpoints = {
        "WordPress API": {
            "cms": "WordPress",
            "url": urljoin(base_url, "/wp-json/"),
            "indicator": "wp/v2"
        },
        "WordPress Includes": {
            "cms": "WordPress",
            "url": urljoin(base_url, "/wp-includes/"),
            "indicator": "Index of /wp-includes"
        },
        "Drupal Core Changelog": {
            "cms": "Drupal",
            "url": urljoin(base_url, "/core/CHANGELOG.txt"),
            "indicator": "Drupal"
        },
        "Joomla Admin Login": {
            "cms": "Joomla",
            "url": urljoin(base_url, "/administrator/"),
            "indicator": "joomla"
        }
    }

    exposed_paths: List[Dict[str, Any]] = []
    cms_detected = "None Detected"

    for name, info in cms_endpoints.items():
        try:
            resp = requests.get(
                info["url"],
                headers={"User-Agent": USER_AGENT},
                timeout=5,
                allow_redirects=True
            )

            if resp.status_code == 200:
                if info["indicator"].lower() in resp.text.lower():
                    cms_detected = info["cms"]
                    exposed_paths.append({
                        "name": name,
                        "cms": info["cms"],
                        "url": info["url"],
                        "status_code": 200,
                        "risk": f"Publicly accessible {name} path ({info['url']})."
                    })
        except requests.RequestException:
            continue

    return {
        "cms_detected": cms_detected,
        "exposed_paths": exposed_paths,
        "has_exposed_cms_paths": len(exposed_paths) > 0
    }
