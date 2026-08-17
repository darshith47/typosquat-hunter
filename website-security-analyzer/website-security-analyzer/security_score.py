"""
security_score.py - Calculates security score out of 100 and generates grade classifications.
Defensive Website Security Analyzer project.
"""

from typing import Dict, Any, List


def calculate_security_score(
    https_info: Dict[str, Any],
    headers_info: Dict[str, Any],
    ssl_info: Dict[str, Any],
    cookies_info: Dict[str, Any],
    public_files_info: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Computes a overall defensive security score (0 - 100) based on configuration analysis.

    Weight Distribution:
    1. HTTPS Usage & Auto-Redirect: 20 points max
    2. Security Headers: 30 points max (5 pts per header present)
    3. SSL Certificate Validity & Expiry: 20 points max
    4. Cookie Security Flags: 15 points max
    5. Public File Hygiene: 15 points max

    Grade Ranges:
    - Excellent: 90 - 100
    - Good: 70 - 89
    - Needs Improvement: 50 - 69
    - Poor: Below 50
    """
    section_scores = {
        "https": 0,
        "headers": 0,
        "ssl": 0,
        "cookies": 0,
        "public_files": 0
    }

    max_section_scores = {
        "https": 20,
        "headers": 30,
        "ssl": 20,
        "cookies": 15,
        "public_files": 15
    }

    recommendations: List[Dict[str, str]] = []

    # -------------------------------------------------------------
    # 1. HTTPS Usage & Redirection (20 points max)
    # -------------------------------------------------------------
    uses_https = https_info.get("uses_https", False)
    redirects = https_info.get("redirects_to_https", False)

    if uses_https and redirects:
        section_scores["https"] = 20
    elif uses_https:
        section_scores["https"] = 14
        recommendations.append({
            "category": "HTTPS",
            "issue": "HTTP does not automatically redirect to HTTPS",
            "fix": "Configure 301 Permanent Redirects from HTTP (port 80) to HTTPS (port 443)."
        })
    else:
        section_scores["https"] = 0
        recommendations.append({
            "category": "HTTPS",
            "issue": "Website is accessible over unencrypted HTTP",
            "fix": "Obtain an SSL/TLS certificate and enforce HTTPS across all web pages."
        })

    # -------------------------------------------------------------
    # 2. Security Headers (30 points max - 5 pts per header present)
    # -------------------------------------------------------------
    headers_found = headers_info.get("headers_found", {})
    total_headers = len(headers_found) if headers_found else 6
    present_count = 0

    for h_name, h_data in headers_found.items():
        if h_data.get("present"):
            present_count += 1
            section_scores["headers"] += 5
        else:
            recommendations.append({
                "category": "Security Header",
                "issue": f"Missing Security Header: '{h_name}'",
                "fix": f"Add the '{h_name}' response header to mitigate risk ({h_data.get('description', '')})."
            })

    # -------------------------------------------------------------
    # 3. SSL Certificate Validity & Expiry (20 points max)
    # -------------------------------------------------------------
    if ssl_info.get("has_ssl") and not ssl_info.get("is_expired"):
        days_rem = ssl_info.get("days_remaining", 0)
        if days_rem > 30:
            section_scores["ssl"] = 20
        elif days_rem > 0:
            section_scores["ssl"] = 12
            recommendations.append({
                "category": "SSL/TLS Certificate",
                "issue": f"SSL Certificate expiring soon ({days_rem} days remaining)",
                "fix": "Renew your SSL/TLS certificate promptly to avoid downtime and security warnings."
            })
        else:
            section_scores["ssl"] = 0
            recommendations.append({
                "category": "SSL/TLS Certificate",
                "issue": "SSL Certificate is expired",
                "fix": "Immediately issue a new valid SSL certificate for your domain."
            })
    else:
        section_scores["ssl"] = 0
        if ssl_info.get("error"):
            recommendations.append({
                "category": "SSL/TLS Certificate",
                "issue": "Invalid or missing SSL certificate",
                "fix": f"Resolve SSL certificate issue: {ssl_info.get('error')}"
            })

    # -------------------------------------------------------------
    # 4. Cookie Security (15 points max)
    # -------------------------------------------------------------
    if not cookies_info.get("has_cookies"):
        # If no cookies set, site gets full credit for cookie hygiene
        section_scores["cookies"] = 15
    else:
        total_cookies = cookies_info.get("total_cookies", 1)
        secure_count = cookies_info.get("secure_cookies_count", 0)
        httponly_count = cookies_info.get("httponly_cookies_count", 0)
        samesite_count = cookies_info.get("samesite_cookies_count", 0)

        # 5 points per flag category based on ratio
        s_score = round((secure_count / total_cookies) * 5)
        h_score = round((httponly_count / total_cookies) * 5)
        ss_score = round((samesite_count / total_cookies) * 5)

        section_scores["cookies"] = s_score + h_score + ss_score

        if secure_count < total_cookies:
            recommendations.append({
                "category": "Cookie Security",
                "issue": "Some cookies are missing the 'Secure' flag",
                "fix": "Add the 'Secure' attribute to ensure cookies are sent only over HTTPS."
            })
        if httponly_count < total_cookies:
            recommendations.append({
                "category": "Cookie Security",
                "issue": "Some cookies are missing the 'HttpOnly' flag",
                "fix": "Add the 'HttpOnly' attribute to prevent client-side JavaScript access to sensitive cookies."
            })
        if samesite_count < total_cookies:
            recommendations.append({
                "category": "Cookie Security",
                "issue": "Some cookies are missing the 'SameSite' attribute",
                "fix": "Set 'SameSite=Strict' or 'SameSite=Lax' on session cookies to prevent CSRF attacks."
            })

    # -------------------------------------------------------------
    # 5. Public Configuration Hygiene (15 points max)
    # -------------------------------------------------------------
    # Good hygiene: robots.txt and sitemap.xml exist or are intentionally configured
    robots_found = public_files_info.get("robots.txt", {}).get("found", False)
    sitemap_found = public_files_info.get("sitemap.xml", {}).get("found", False)

    file_score = 0
    if robots_found:
        file_score += 8
    else:
        recommendations.append({
            "category": "Public Files",
            "issue": "robots.txt not found",
            "fix": "Create a 'robots.txt' file to guide search engine crawlers on publicly indexable paths."
        })

    if sitemap_found:
        file_score += 7
    else:
        recommendations.append({
            "category": "Public Files",
            "issue": "sitemap.xml not found",
            "fix": "Provide a 'sitemap.xml' file to assist search engine indexing."
        })

    section_scores["public_files"] = file_score

    # -------------------------------------------------------------
    # Calculate Total Score & Determine Grade
    # -------------------------------------------------------------
    total_score = sum(section_scores.values())

    if total_score >= 90:
        grade = "Excellent"
        color = "#00D26A"  # Vibrant Emerald Green
        badge_symbol = "🛡️ Excellent"
    elif total_score >= 70:
        grade = "Good"
        color = "#2D8CFF"  # Modern Azure Blue
        badge_symbol = "✅ Good"
    elif total_score >= 50:
        grade = "Needs Improvement"
        color = "#FFB000"  # Vibrant Amber/Yellow
        badge_symbol = "⚠️ Needs Improvement"
    else:
        grade = "Poor"
        color = "#FF453A"  # Vibrant Coral Red
        badge_symbol = "❌ Poor"

    return {
        "total_score": total_score,
        "max_possible_score": 100,
        "grade": grade,
        "color": color,
        "badge": badge_symbol,
        "section_scores": section_scores,
        "max_section_scores": max_section_scores,
        "recommendations": recommendations
    }
