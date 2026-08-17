"""
report_generator.py - Report exporter module for TXT and PDF formats.
Defensive Website Security Analyzer project.
"""

from datetime import datetime
from typing import Dict, Any, Tuple
import os

try:
    from fpdf import FPDF
    FPDF_AVAILABLE = True
except ImportError:
    FPDF_AVAILABLE = False


def generate_txt_report(analysis_results: Dict[str, Any]) -> str:
    """
    Generates a structured plain text security audit report.

    Args:
        analysis_results (Dict[str, Any]): Consolidated results from all security modules.

    Returns:
        str: Plain text report content.
    """
    url_info = analysis_results.get("url_info", {})
    score_info = analysis_results.get("score_info", {})
    headers_info = analysis_results.get("headers_info", {})
    https_info = analysis_results.get("https_info", {})
    ssl_info = analysis_results.get("ssl_info", {})
    cookies_info = analysis_results.get("cookies_info", {})
    public_files_info = analysis_results.get("public_files_info", {})
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = []
    lines.append("================================================================================")
    lines.append("                    WEBSITE SECURITY ANALYZER - REPORT                         ")
    lines.append("================================================================================")
    lines.append(f"Target Website : {url_info.get('normalized_url', 'N/A')}")
    lines.append(f"Audit Date     : {timestamp}")
    lines.append(f"Overall Score  : {score_info.get('total_score', 0)} / 100")
    lines.append(f"Security Grade : {score_info.get('grade', 'N/A')}")
    lines.append("================================================================================")
    lines.append("")

    # 1. Executive Summary & Website Info
    lines.append("[1] WEBSITE METADATA & HTTPS STATUS")
    lines.append("--------------------------------------------------------------------------------")
    lines.append(f"HTTP Status Code  : {headers_info.get('status_code', 'N/A')}")
    lines.append(f"Server Header     : {headers_info.get('server', 'N/A')}")
    lines.append(f"Content-Type      : {headers_info.get('content_type', 'N/A')}")
    lines.append(f"Response Time     : {headers_info.get('response_time_ms', 0)} ms")
    lines.append(f"HTTPS Enforced    : {'YES' if https_info.get('uses_https') else 'NO'}")
    lines.append(f"HTTP -> HTTPS Auto-Redirect : {'YES' if https_info.get('redirects_to_https') else 'NO'}")
    lines.append("")

    # 2. SSL Certificate Details
    lines.append("[2] SSL / TLS CERTIFICATE INFORMATION")
    lines.append("--------------------------------------------------------------------------------")
    lines.append(f"Certificate Present : {'YES' if ssl_info.get('has_ssl') else 'NO'}")
    lines.append(f"Issuer              : {ssl_info.get('issuer', 'N/A')}")
    lines.append(f"Issued Date         : {ssl_info.get('issued_date', 'N/A')}")
    lines.append(f"Expiration Date     : {ssl_info.get('expiration_date', 'N/A')}")
    lines.append(f"Days Remaining      : {ssl_info.get('days_remaining', 0)} days")
    lines.append(f"Certificate Expired : {'YES' if ssl_info.get('is_expired') else 'NO'}")
    if ssl_info.get("error"):
        lines.append(f"SSL Issues / Notes  : {ssl_info.get('error')}")
    lines.append("")

    # 3. Security Headers Analysis
    lines.append("[3] SECURITY HEADERS ANALYSIS")
    lines.append("--------------------------------------------------------------------------------")
    headers_found = headers_info.get("headers_found", {})
    for h_name, h_val in headers_found.items():
        status = "[ PASS ]" if h_val.get("present") else "[MISSING]"
        lines.append(f"{status:<10} {h_name}")
        lines.append(f"            Value : {h_val.get('value')}")
        lines.append(f"            Info  : {h_val.get('description')}")
        lines.append("")

    # 4. Cookie Security Analysis
    lines.append("[4] COOKIE SECURITY ANALYSIS")
    lines.append("--------------------------------------------------------------------------------")
    lines.append(f"Total Cookies Found    : {cookies_info.get('total_cookies', 0)}")
    lines.append(f"Secure Flag Count      : {cookies_info.get('secure_cookies_count', 0)}")
    lines.append(f"HttpOnly Flag Count    : {cookies_info.get('httponly_cookies_count', 0)}")
    lines.append(f"SameSite Attribute     : {cookies_info.get('samesite_cookies_count', 0)}")
    lines.append("")
    for c in cookies_info.get("cookies_details", []):
        sec_str = "Secure" if c["secure"] else "NO-Secure"
        http_str = "HttpOnly" if c["httponly"] else "NO-HttpOnly"
        lines.append(f"Cookie: {c['name']} (Domain: {c['domain']}) -> [{sec_str}] [{http_str}] [SameSite: {c['samesite']}]")
    lines.append("")

    # 5. Public Configuration Files
    lines.append("[5] PUBLIC CONFIGURATION FILES")
    lines.append("--------------------------------------------------------------------------------")
    for f_name, f_data in public_files_info.items():
        status_str = "FOUND (HTTP 200)" if f_data.get("found") else f"NOT FOUND (HTTP {f_data.get('status_code')})"
        lines.append(f"{f_name:<15}: {status_str}")
        lines.append(f" URL            : {f_data.get('url')}")
    lines.append("")

    # 6. Actionable Security Recommendations
    lines.append("[6] ACTIONABLE DEFENSIVE RECOMMENDATIONS")
    lines.append("--------------------------------------------------------------------------------")
    recs = score_info.get("recommendations", [])
    if not recs:
        lines.append("Great job! No major defensive configuration issues detected.")
    else:
        for idx, r in enumerate(recs, 1):
            lines.append(f"{idx}. [{r['category']}] {r['issue']}")
            lines.append(f"   Recommendation: {r['fix']}")
            lines.append("")

    lines.append("================================================================================")
    lines.append(" End of Defensive Security Analysis Report. Generated by Website Security Analyzer.")
    lines.append("================================================================================")

    return "\n".join(lines)


class SecurityPDFReport(FPDF):
    """Custom FPDF class for generating styled PDF reports."""
    def header(self):
        self.set_font("Helvetica", "B", 14)
        self.cell(0, 8, "Website Security Audit Report", border=False, new_x="LMARGIN", new_y="NEXT", align="L")
        self.set_font("Helvetica", "", 9)
        self.set_text_color(100, 100, 100)
        self.cell(0, 5, "Defensive Security Configuration Analysis", border=False, new_x="LMARGIN", new_y="NEXT", align="L")
        self.ln(3)
        self.set_draw_color(200, 200, 200)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}} - Generated by Website Security Analyzer", align="C")


def generate_pdf_report(analysis_results: Dict[str, Any]) -> bytes:
    """
    Generates a clean PDF binary report using FPDF.

    Args:
        analysis_results (Dict[str, Any]): Results dictionary.

    Returns:
        bytes: PDF content as byte array.
    """
    if not FPDF_AVAILABLE:
        raise RuntimeError("fpdf2 library is not installed. Please install 'fpdf2' to export PDF reports.")

    url_info = analysis_results.get("url_info", {})
    score_info = analysis_results.get("score_info", {})
    headers_info = analysis_results.get("headers_info", {})
    https_info = analysis_results.get("https_info", {})
    ssl_info = analysis_results.get("ssl_info", {})
    cookies_info = analysis_results.get("cookies_info", {})
    public_files_info = analysis_results.get("public_files_info", {})

    pdf = SecurityPDFReport()
    pdf.alias_nb_pages()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    # Title Banner & Target Info
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 7, f"Target Website: {url_info.get('normalized_url', 'N/A')}", new_x="LMARGIN", new_y="NEXT")
    
    pdf.set_font("Helvetica", "", 10)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pdf.cell(0, 6, f"Audit Timestamp: {timestamp}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # Score Card Banner
    score = score_info.get("total_score", 0)
    grade = score_info.get("grade", "N/A")
    
    pdf.set_fill_color(240, 244, 248)
    pdf.rect(10, pdf.get_y(), 190, 20, style="F")
    
    pdf.set_font("Helvetica", "B", 14)
    if score >= 90:
        pdf.set_text_color(0, 150, 70)
    elif score >= 70:
        pdf.set_text_color(30, 100, 220)
    elif score >= 50:
        pdf.set_text_color(220, 140, 0)
    else:
        pdf.set_text_color(220, 40, 40)

    pdf.cell(95, 20, f" Overall Security Score: {score} / 100", align="L")
    pdf.cell(95, 20, f"Grade: {grade}  ", align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    # Section 1: Overview & SSL
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "1. Website Metadata & SSL Certificate", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)

    ssl_status = f"Valid ({ssl_info.get('days_remaining', 0)} days remaining)" if ssl_info.get("has_ssl") and not ssl_info.get("is_expired") else "Invalid / Expired / None"
    
    meta_table = [
        ("HTTP Status Code", str(headers_info.get("status_code", "N/A"))),
        ("Server Header", str(headers_info.get("server", "N/A"))),
        ("Response Time", f"{headers_info.get('response_time_ms', 0)} ms"),
        ("HTTPS Auto-Redirect", "Yes" if https_info.get("redirects_to_https") else "No"),
        ("SSL Certificate Issuer", str(ssl_info.get("issuer", "N/A"))),
        ("SSL Expiration Date", str(ssl_info.get("expiration_date", "N/A"))),
        ("SSL Certificate Status", ssl_status),
    ]

    for label, val in meta_table:
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(60, 6, label + ":", border=0)
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(130, 6, val, border=0, new_x="LMARGIN", new_y="NEXT")

    pdf.ln(4)

    # Section 2: Security Headers
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "2. HTTP Security Headers Analysis", new_x="LMARGIN", new_y="NEXT")
    
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(230, 230, 230)
    pdf.cell(65, 7, "Header Name", border=1, fill=True)
    pdf.cell(30, 7, "Status", border=1, fill=True)
    pdf.cell(95, 7, "Header Value", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 8)
    headers_found = headers_info.get("headers_found", {})

    for h_name, h_data in headers_found.items():
        present = h_data.get("present", False)
        val = str(h_data.get("value", "Missing"))
        val_str = (val[:55] + "...") if len(val) > 55 else val

        if present:
            pdf.set_text_color(0, 120, 0)
            status_text = "PASS"
        else:
            pdf.set_text_color(180, 0, 0)
            status_text = "MISSING"

        pdf.set_draw_color(220, 220, 220)
        pdf.cell(65, 6, h_name, border=1)
        pdf.cell(30, 6, status_text, border=1)
        pdf.set_text_color(0, 0, 0)
        pdf.cell(95, 6, val_str, border=1, new_x="LMARGIN", new_y="NEXT")

    pdf.ln(5)

    # Section 3: Recommendations
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 7, "3. Actionable Security Recommendations", new_x="LMARGIN", new_y="NEXT")
    
    pdf.set_font("Helvetica", "", 9)
    recs = score_info.get("recommendations", [])
    if not recs:
        pdf.cell(0, 6, "No major defensive issues detected! All tested controls passed.", new_x="LMARGIN", new_y="NEXT")
    else:
        for idx, r in enumerate(recs, 1):
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(180, 50, 0)
            pdf.cell(0, 5, f"{idx}. [{r['category']}] {r['issue']}", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(50, 50, 50)
            pdf.multi_cell(0, 5, f"Fix: {r['fix']}")
            pdf.ln(2)

    return bytes(pdf.output())
