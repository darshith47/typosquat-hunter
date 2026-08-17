"""
tech_detector.py - Technology Stack Fingerprinting and Version Disclosure Detection Module.
Detects Web Servers, Server-side Languages, CMS Platforms, and Frontend/Backend Frameworks.
Defensive Website Security Analyzer project.
"""

import re
from typing import Dict, Any, List
import requests

# Tech signatures dictionary containing headers, meta tags, cookies, and regex patterns
TECH_SIGNATURES = {
    "Apache": {
        "category": "Web Server",
        "header_patterns": [r"Apache(?:/([0-9.]+))?"],
        "meta_patterns": [],
        "body_patterns": [r"Apache/([0-9.]+)"]
    },
    "Nginx": {
        "category": "Web Server",
        "header_patterns": [r"nginx(?:/([0-9.]+))?"],
        "meta_patterns": [],
        "body_patterns": []
    },
    "Microsoft-IIS": {
        "category": "Web Server",
        "header_patterns": [r"Microsoft-IIS(?:/([0-9.]+))?"],
        "meta_patterns": [],
        "body_patterns": []
    },
    "PHP": {
        "category": "Programming Language",
        "header_patterns": [r"PHP(?:/([0-9.]+))?"],
        "cookie_patterns": ["PHPSESSID"],
        "body_patterns": []
    },
    "Node.js": {
        "category": "Runtime Environment",
        "header_patterns": [r"Express", r"Node\.js"],
        "cookie_patterns": ["connect.sid"],
        "body_patterns": []
    },
    "Python / Django": {
        "category": "Web Framework",
        "header_patterns": [r"WSGIServer", r"gunicorn"],
        "cookie_patterns": ["csrftoken", "sessionid"],
        "body_patterns": [r"csrfmiddlewaretoken"]
    },
    "Python / Flask": {
        "category": "Web Framework",
        "header_patterns": [r"Werkzeug"],
        "cookie_patterns": ["session"],
        "body_patterns": []
    },
    "WordPress": {
        "category": "CMS",
        "meta_patterns": [r"WordPress\s*([0-9.]+)?"],
        "body_patterns": [r"/wp-content/", r"/wp-includes/", r"wp-embed\.min\.js"],
        "header_patterns": [r"x-powered-by: wp"]
    },
    "Drupal": {
        "category": "CMS",
        "meta_patterns": [r"Drupal\s*([0-9.]+)?"],
        "header_patterns": [r"X-Generator:\s*Drupal\s*([0-9.]+)?"],
        "body_patterns": [r"Drupal\.settings", r"/sites/default/files/"]
    },
    "Joomla": {
        "category": "CMS",
        "meta_patterns": [r"Joomla!\s*-?\s*Open Source Content Management\s*([0-9.]+)?"],
        "body_patterns": [r"/media/system/js/", r"/components/com_"]
    },
    "React": {
        "category": "Frontend Library",
        "body_patterns": [r"reactRoot", r"data-reactid", r"_reactListening", r"static/js/main\."]
    }
}


def detect_technology_stack(response: requests.Response) -> Dict[str, Any]:
    """
    Analyzes HTTP response headers, cookies, and HTML source code to identify technology stack.

    Args:
        response (requests.Response): Response object from target website.

    Returns:
        Dict[str, Any]: Identified technologies, category, version string (if exposed), and version disclosure risks.
    """
    detected_tech: List[Dict[str, Any]] = []
    version_disclosures: List[Dict[str, Any]] = []

    if not response:
        return {
            "detected_tech": [],
            "version_disclosures": [],
            "tech_count": 0,
            "has_version_disclosure": False
        }

    headers_str = "\n".join([f"{k}: {v}" for k, v in response.headers.items()])
    html_body = response.text if response.text else ""

    # Parse cookies names
    cookie_names = [c.name for c in response.cookies]

    # Process each technology signature
    for tech_name, sig in TECH_SIGNATURES.items():
        found = False
        detected_version = None

        # Check Headers
        for pattern in sig.get("header_patterns", []):
            match = re.search(pattern, headers_str, re.IGNORECASE)
            if match:
                found = True
                if match.groups() and match.group(1):
                    detected_version = match.group(1)
                break

        # Check Cookies
        if not found:
            for c_pat in sig.get("cookie_patterns", []):
                if any(c_pat.lower() in c.lower() for c in cookie_names):
                    found = True
                    break

        # Check HTML Meta Generator tags & Body
        if not found or not detected_version:
            for b_pat in sig.get("body_patterns", []) + sig.get("meta_patterns", []):
                match = re.search(b_pat, html_body, re.IGNORECASE)
                if match:
                    found = True
                    if match.groups() and match.group(1):
                        detected_version = match.group(1)
                    break

        if found:
            item = {
                "name": tech_name,
                "category": sig["category"],
                "version": detected_version if detected_version else "Version Hidden",
                "version_exposed": bool(detected_version)
            }
            detected_tech.append(item)

            if detected_version:
                version_disclosures.append({
                    "technology": tech_name,
                    "version": detected_version,
                    "source": "HTTP Header / HTML Source",
                    "risk": f"Public disclosure of exact version string '{detected_version}' allows targeted CVE lookup."
                })

    return {
        "detected_tech": detected_tech,
        "version_disclosures": version_disclosures,
        "tech_count": len(detected_tech),
        "has_version_disclosure": len(version_disclosures) > 0
    }
