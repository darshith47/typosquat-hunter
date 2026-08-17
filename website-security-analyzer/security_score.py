"""
security_score.py - Professional Defensive Security Scoring and Risk Assessment Engine.
Computes numerical score (0-100), Letter Grade (A+, A, B, C, D, F), Risk Level, and Findings Matrix.
Defensive Website Security Assessment Platform.
"""

from typing import Dict, Any, List


def calculate_security_score(
    https_info: Dict[str, Any],
    headers_info: Dict[str, Any],
    ssl_info: Dict[str, Any],
    cookies_info: Dict[str, Any],
    public_files_info: Dict[str, Any],
    tech_info: Dict[str, Any],
    cms_info: Dict[str, Any],
    tls_info: Dict[str, Any],
    cve_info: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Computes numerical score (0-100), maps to commercial Letter Grade (A+, A, B, C, D, F),
    Risk Classification (Critical, High, Medium, Low, Informational), and total findings summary.
    """
    section_scores = {
        "https_tls": 0,
        "headers": 0,
        "ssl": 0,
        "cookies": 0,
        "public_cms": 0,
        "tech_hygiene": 0,
        "cve_health": 0
    }

    max_section_scores = {
        "https_tls": 15,
        "headers": 25,
        "ssl": 15,
        "cookies": 10,
        "public_cms": 10,
        "tech_hygiene": 10,
        "cve_health": 15
    }

    findings_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0
    }

    recommendations: List[Dict[str, Any]] = []

    # 1. HTTPS & TLS Health (15 pts)
    uses_https = https_info.get("uses_https", False)
    redirects = https_info.get("redirects_to_https", False)
    hsts = tls_info.get("hsts_present", False)

    if uses_https and redirects:
        section_scores["https_tls"] += 10
    elif uses_https:
        section_scores["https_tls"] += 6
        findings_counts["High"] += 1
        recommendations.append({
            "category": "HTTPS Configuration",
            "severity": "High",
            "issue": "HTTP connection does not automatically redirect to HTTPS.",
            "fix": "Enforce 301 Permanent Redirects from HTTP (port 80) to HTTPS (port 443)."
        })
    else:
        findings_counts["Critical"] += 1
        recommendations.append({
            "category": "HTTPS Configuration",
            "severity": "Critical",
            "issue": "Website communicates over unencrypted HTTP protocol.",
            "fix": "Enforce HTTPS across all application endpoints and install a valid TLS certificate."
        })

    if hsts:
        section_scores["https_tls"] += 5
    else:
        findings_counts["Medium"] += 1
        recommendations.append({
            "category": "TLS / HSTS",
            "severity": "Medium",
            "issue": "Strict-Transport-Security (HSTS) response header is missing.",
            "fix": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'."
        })

    # 2. Security Headers (25 pts)
    headers_found = headers_info.get("headers_found", {})
    for h_name, h_data in headers_found.items():
        if h_data.get("present"):
            section_scores["headers"] += 4
        else:
            sev = h_data.get("risk_level", "Medium")
            if sev == "High":
                findings_counts["High"] += 1
            elif sev == "Medium":
                findings_counts["Medium"] += 1
            else:
                findings_counts["Low"] += 1

            recommendations.append({
                "category": "Security Header",
                "severity": sev,
                "issue": f"Missing Header: '{h_name}'",
                "fix": f"Configure '{h_name}' header ({h_data.get('description', '')})."
            })

    # 3. SSL Certificate Health (15 pts)
    if ssl_info.get("has_ssl") and not ssl_info.get("is_expired"):
        days_rem = ssl_info.get("days_remaining", 0)
        if days_rem > 30:
            section_scores["ssl"] = 15
        elif days_rem > 0:
            section_scores["ssl"] = 8
            findings_counts["Medium"] += 1
            recommendations.append({
                "category": "SSL Certificate",
                "severity": "Medium",
                "issue": f"SSL Certificate expiring soon ({days_rem} days remaining).",
                "fix": "Renew your SSL certificate promptly to avoid service disruption."
            })
    else:
        findings_counts["Critical"] += 1
        recommendations.append({
            "category": "SSL Certificate",
            "severity": "Critical",
            "issue": "SSL Certificate is expired, untrusted, or missing.",
            "fix": "Issue a valid, trusted SSL/TLS certificate for your server hostname."
        })

    # 4. Cookie Security (10 pts)
    if not cookies_info.get("has_cookies"):
        section_scores["cookies"] = 10
    else:
        tot = cookies_info.get("total_cookies", 1)
        sec = cookies_info.get("secure_cookies_count", 0)
        http = cookies_info.get("httponly_cookies_count", 0)
        same = cookies_info.get("samesite_cookies_count", 0)

        section_scores["cookies"] = round(((sec + http + same) / (3 * tot)) * 10)

        if sec < tot:
            findings_counts["Medium"] += 1
            recommendations.append({
                "category": "Cookie Security",
                "severity": "Medium",
                "issue": "Some cookies lack the 'Secure' attribute flag.",
                "fix": "Set the 'Secure' flag on all cookies to ensure transmission over HTTPS only."
            })
        if http < tot:
            findings_counts["Medium"] += 1
            recommendations.append({
                "category": "Cookie Security",
                "severity": "Medium",
                "issue": "Some cookies lack the 'HttpOnly' attribute flag.",
                "fix": "Set the 'HttpOnly' flag to prevent client-side JavaScript access to session tokens."
            })

    # 5. Public Files & CMS Exposure (10 pts)
    pub_score = 10
    if cms_info.get("has_exposed_cms_paths"):
        pub_score -= 5
        findings_counts["Medium"] += 1
        recommendations.append({
            "category": "CMS Exposure",
            "severity": "Medium",
            "issue": f"Public CMS administrative paths exposed ({cms_info.get('cms_detected')}).",
            "fix": "Restrict public access to internal CMS directories and admin portals."
        })
    section_scores["public_cms"] = max(0, pub_score)

    # 6. Technology Version Disclosure (10 pts)
    if not tech_info.get("has_version_disclosure"):
        section_scores["tech_hygiene"] = 10
    else:
        section_scores["tech_hygiene"] = 3
        for v in tech_info.get("version_disclosures", []):
            findings_counts["Informational"] += 1
            recommendations.append({
                "category": "Version Disclosure",
                "severity": "Informational",
                "issue": f"Public version string banner: {v['technology']} {v['version']}.",
                "fix": "Configure server response headers and HTML meta tags to hide version numbers."
            })

    # 7. Disclosed Vulnerabilities / CVE Health (15 pts)
    cve_sev = cve_info.get("severity_counts", {})
    crit_cves = cve_sev.get("Critical", 0)
    high_cves = cve_sev.get("High", 0)

    findings_counts["Critical"] += crit_cves
    findings_counts["High"] += high_cves
    findings_counts["Medium"] += cve_sev.get("Medium", 0)
    findings_counts["Low"] += cve_sev.get("Low", 0)

    if crit_cves > 0:
        section_scores["cve_health"] = 0
    elif high_cves > 0:
        section_scores["cve_health"] = 4
    else:
        section_scores["cve_health"] = 15

    for v in cve_info.get("vulnerabilities", []):
        if v.get("cve_id") != "INFO-VER-01":
            recommendations.append({
                "category": f"CVE Vulnerability ({v['severity']})",
                "severity": v["severity"],
                "issue": f"Mapped CVE for {v['tech']} {v['version']}: {v['cve_id']} (CVSS {v['cvss']})",
                "fix": f"{v['fix']} ({v['summary']})"
            })

    # Calculate Total Score & Determine Letter Grade
    total_score = min(100, max(0, sum(section_scores.values())))
    total_findings = sum(findings_counts.values())

    if total_score >= 95 and findings_counts["Critical"] == 0 and findings_counts["High"] == 0:
        letter_grade = "A+"
        risk_level = "Informational / Low Risk"
        color = "#10B981"  # Emerald
    elif total_score >= 90 and findings_counts["Critical"] == 0:
        letter_grade = "A"
        risk_level = "Low Risk"
        color = "#10B981"
    elif total_score >= 80:
        letter_grade = "B"
        risk_level = "Adequate Posture"
        color = "#0284C7"  # Primary Blue
    elif total_score >= 70:
        letter_grade = "C"
        risk_level = "Moderate Risk"
        color = "#0284C7"
    elif total_score >= 50 or findings_counts["High"] > 0:
        letter_grade = "D"
        risk_level = "High Risk"
        color = "#F59E0B"  # Warning Amber
    else:
        letter_grade = "F"
        risk_level = "Critical Risk"
        color = "#EF4444"  # Danger Crimson

    return {
        "total_score": total_score,
        "letter_grade": letter_grade,
        "risk_level": risk_level,
        "color": color,
        "section_scores": section_scores,
        "max_section_scores": max_section_scores,
        "findings_counts": findings_counts,
        "total_findings": total_findings,
        "recommendations": recommendations
    }
