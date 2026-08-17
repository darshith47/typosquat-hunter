"""
cve_lookup.py - Vulnerability Intelligence Module.
Maps detected software stack & version banners to publicly disclosed CVEs.
Includes search and severity filtering utilities.
Defensive Website Security Assessment Platform.
"""

from typing import Dict, Any, List
import re

KNOWN_CVE_DATABASE: Dict[str, List[Dict[str, Any]]] = {
    "PHP": [
        {
            "max_version": "7.4.33",
            "cve_id": "CVE-2022-31629",
            "severity": "Critical",
            "cvss": 9.8,
            "published": "2022-09-28",
            "summary": "Buffer overflow in PHP core array handling leading to remote code execution risk.",
            "fix": "Upgrade PHP to version 8.1 or higher immediately. Unsupported EOL version.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2022-31629"
        },
        {
            "max_version": "8.0.25",
            "cve_id": "CVE-2022-31630",
            "severity": "High",
            "cvss": 7.5,
            "published": "2022-10-31",
            "summary": "Out-of-bounds read vulnerability in PHP GD extension handling GIF images.",
            "fix": "Upgrade PHP to version 8.1.12 or 8.2.0.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2022-31630"
        }
    ],
    "Apache": [
        {
            "max_version": "2.4.49",
            "cve_id": "CVE-2021-41773",
            "severity": "Critical",
            "cvss": 9.8,
            "published": "2021-10-05",
            "summary": "Path traversal and Remote Code Execution vulnerability in Apache HTTP Server 2.4.49.",
            "fix": "Upgrade Apache HTTP Server to 2.4.51 or higher.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
        },
        {
            "max_version": "2.4.50",
            "cve_id": "CVE-2021-42013",
            "severity": "Critical",
            "cvss": 9.8,
            "published": "2021-10-08",
            "summary": "Incomplete fix for CVE-2021-41773 allowing path traversal and CGI script execution.",
            "fix": "Upgrade Apache HTTP Server to 2.4.51 or higher.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-42013"
        }
    ],
    "Nginx": [
        {
            "max_version": "1.20.0",
            "cve_id": "CVE-2021-23017",
            "severity": "High",
            "cvss": 7.7,
            "published": "2021-05-25",
            "summary": "1-byte memory overwrite vulnerability in Nginx DNS resolver module.",
            "fix": "Upgrade Nginx to version 1.20.1, 1.21.0, or newer.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"
        }
    ],
    "WordPress": [
        {
            "max_version": "5.8.1",
            "cve_id": "CVE-2021-44223",
            "severity": "High",
            "cvss": 7.5,
            "published": "2022-01-06",
            "summary": "Cross-Site Scripting (XSS) vulnerability in WordPress block editor component.",
            "fix": "Update WordPress core to version 5.8.3 or latest 6.x release.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-44223"
        },
        {
            "max_version": "5.0.0",
            "cve_id": "CVE-2019-8942",
            "severity": "Critical",
            "cvss": 9.8,
            "published": "2019-02-20",
            "summary": "WordPress Remote Code Execution vulnerability in post media attachment processing.",
            "fix": "Immediately update WordPress core to 5.1.1 or higher.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2019-8942"
        }
    ],
    "Drupal": [
        {
            "max_version": "7.57",
            "cve_id": "CVE-2018-7600",
            "severity": "Critical",
            "cvss": 9.8,
            "published": "2018-03-28",
            "summary": "Drupalgeddon2 Remote Code Execution vulnerability in Drupal core form API.",
            "fix": "Upgrade Drupal to version 7.58, 8.5.1, or higher.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2018-7600"
        }
    ],
    "Joomla": [
        {
            "max_version": "3.9.24",
            "cve_id": "CVE-2021-23126",
            "severity": "High",
            "cvss": 7.5,
            "published": "2021-03-04",
            "summary": "Insecure permissions in Joomla core filesystem API.",
            "fix": "Upgrade Joomla to version 3.9.25 or 4.x.",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-23126"
        }
    ]
}


def compare_versions(v1_str: str, v2_str: str) -> int:
    """Compares two semantic version strings."""
    def parse_v(v):
        return [int(x) for x in re.findall(r"\d+", v)]

    parts1 = parse_v(v1_str)
    parts2 = parse_v(v2_str)

    length = max(len(parts1), len(parts2))
    parts1.extend([0] * (length - len(parts1)))
    parts2.extend([0] * (length - len(parts2)))

    if parts1 < parts2:
        return -1
    elif parts1 > parts2:
        return 1
    return 0


def get_vulnerabilities_for_stack(detected_tech_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Maps detected technology stack & version strings to disclosed CVE records."""
    vulnerabilities: List[Dict[str, Any]] = []
    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0
    }

    for item in detected_tech_list:
        tech_name = item.get("name")
        version = item.get("version")

        if item.get("version_exposed") and version != "Version Hidden":
            vulnerabilities.append({
                "tech": tech_name,
                "version": version,
                "cve_id": "INFO-VER-01",
                "severity": "Informational",
                "cvss": 0.0,
                "published": "N/A",
                "summary": f"Public version string header/banner exposed: '{tech_name} {version}'.",
                "fix": "Suppress software version banners in server headers and generator tags.",
                "reference": "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
            })
            severity_counts["Informational"] += 1

        for db_key, cve_list in KNOWN_CVE_DATABASE.items():
            if db_key.lower() in tech_name.lower():
                for cve_entry in cve_list:
                    max_ver = cve_entry["max_version"]
                    if version != "Version Hidden" and compare_versions(version, max_ver) <= 0:
                        vuln_item = {
                            "tech": tech_name,
                            "version": version,
                            "cve_id": cve_entry["cve_id"],
                            "severity": cve_entry["severity"],
                            "cvss": cve_entry["cvss"],
                            "published": cve_entry["published"],
                            "summary": cve_entry["summary"],
                            "fix": cve_entry["fix"],
                            "reference": cve_entry["reference"]
                        }
                        vulnerabilities.append(vuln_item)
                        severity_counts[cve_entry["severity"]] += 1

    total_cves = len([v for v in vulnerabilities if v["cve_id"] != "INFO-VER-01"])

    return {
        "vulnerabilities": vulnerabilities,
        "severity_counts": severity_counts,
        "total_cves": total_cves,
        "has_critical_or_high": (severity_counts["Critical"] > 0 or severity_counts["High"] > 0)
    }


def filter_vulnerabilities(
    vuln_list: List[Dict[str, Any]],
    query: str = "",
    severity_filters: List[str] = None
) -> List[Dict[str, Any]]:
    """Filters vulnerabilities list by search text query and selected severities."""
    if severity_filters is None:
        severity_filters = ["Critical", "High", "Medium", "Low", "Informational"]

    filtered = []
    q_lower = query.lower().strip()

    for v in vuln_list:
        if v["severity"] not in severity_filters:
            continue

        if q_lower:
            text_match = (
                q_lower in v["cve_id"].lower() or
                q_lower in v["tech"].lower() or
                q_lower in v["summary"].lower() or
                q_lower in v["fix"].lower()
            )
            if not text_match:
                continue

        filtered.append(v)

    return filtered
