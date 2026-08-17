"""
cookies_checker.py - Cookie Security Analysis module.
Checks set cookies for Secure, HttpOnly, and SameSite attribute flags.
Defensive Website Security Analyzer project.
"""

from typing import Dict, Any, List
import requests


def analyze_cookies(response: requests.Response) -> Dict[str, Any]:
    """
    Analyzes all cookies sent by the server in Set-Cookie headers.

    Args:
        response (requests.Response): The HTTP response object returned by requests.

    Returns:
        Dict[str, Any]: Detailed breakdown of cookies and security flag compliance.
    """
    result: Dict[str, Any] = {
        "total_cookies": 0,
        "secure_cookies_count": 0,
        "httponly_cookies_count": 0,
        "samesite_cookies_count": 0,
        "fully_secured_count": 0,
        "cookies_details": [],
        "has_cookies": False,
        "overall_status": "PASS"
    }

    if not response:
        return result

    # Standard Requests jar cookies
    cookies_jar = response.cookies
    # Raw headers to parse exact raw Set-Cookie strings for exact SameSite flag verification
    set_cookie_headers = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw, "headers") else []

    if not cookies_jar and not set_cookie_headers:
        result["has_cookies"] = False
        return result

    result["has_cookies"] = True
    result["total_cookies"] = len(cookies_jar)

    # Process each cookie in cookie jar
    for cookie in cookies_jar:
        c_name = cookie.name
        is_secure = cookie.secure
        # HttpOnly attribute handling in requests Cookie object
        is_httponly = getattr(cookie, "_rest", {}).get("HttpOnly") is not None or getattr(cookie, "_rest", {}).get("httponly") is not None
        
        # Check raw Set-Cookie headers for SameSite attribute (Strict / Lax / None)
        samesite_val = "Not Set"
        for raw_header in set_cookie_headers:
            if c_name in raw_header:
                header_parts = [p.strip() for p in raw_header.split(";")]
                for part in header_parts:
                    if part.lower().startswith("samesite="):
                        samesite_val = part.split("=")[1].strip().capitalize()
                        break
                    elif part.lower() == "httponly":
                        is_httponly = True

        # Evaluate risk flags
        missing_flags = []
        if not is_secure:
            missing_flags.append("Secure")
        if not is_httponly:
            missing_flags.append("HttpOnly")
        if samesite_val == "Not Set":
            missing_flags.append("SameSite")

        if is_secure:
            result["secure_cookies_count"] += 1
        if is_httponly:
            result["httponly_cookies_count"] += 1
        if samesite_val in ["Strict", "Lax"]:
            result["samesite_cookies_count"] += 1

        is_fully_secured = (is_secure and is_httponly and samesite_val in ["Strict", "Lax"])
        if is_fully_secured:
            result["fully_secured_count"] += 1

        result["cookies_details"].append({
            "name": c_name,
            "domain": cookie.domain,
            "path": cookie.path,
            "secure": is_secure,
            "httponly": is_httponly,
            "samesite": samesite_val,
            "is_fully_secured": is_fully_secured,
            "missing_flags": missing_flags
        })

    # Calculate overall cookies security status
    if result["total_cookies"] > 0:
        if result["fully_secured_count"] == result["total_cookies"]:
            result["overall_status"] = "PASS (All cookies secured)"
        elif result["secure_cookies_count"] > 0:
            result["overall_status"] = "PARTIAL (Some flags missing)"
        else:
            result["overall_status"] = "POOR (Missing essential security flags)"

    return result
