"""
report_generator.py - Enterprise Report Exporter Module for TXT and PDF formats.
Generates corporate executive summaries, risk matrices, technology inventories, CVE intelligence tables, and remediation plans.
Defensive Website Security Assessment Platform.
"""

from datetime import datetime
from typing import Dict, Any

try:
    from fpdf import FPDF
    FPDF_AVAILABLE = True
except ImportError:
    FPDF_AVAILABLE = False


def generate_txt_report(analysis_results: Dict[str, Any]) -> str:
    """Generates structured corporate plain text security assessment report."""
    url_info = analysis_results.get("url_info", {})
    score_info = analysis_results.get("score_info", {})
    headers_info = analysis_results.get("headers_info", {})
    https_info = analysis_results.get("https_info", {})
    ssl_info = analysis_results.get("ssl_info", {})
    cookies_info = analysis_results.get("cookies_info", {})
    public_files_info = analysis_results.get("public_files_info", {})
    tech_info = analysis_results.get("tech_info", {})
    cms_info = analysis_results.get("cms_info", {})
    tls_info = analysis_results.get("tls_info", {})
    cve_info = analysis_results.get("cve_info", {})
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = []
    lines.append("================================================================================")
    lines.append("       ADVANCED DEFENSIVE WEBSITE SECURITY ASSESSMENT REPORT (SOC / VAPT)       ")
    lines.append("================================================================================")
    lines.append(f"Target Website   : {url_info.get('normalized_url', 'N/A')}")
    lines.append(f"Assessment Date  : {timestamp}")
    lines.append(f"Security Score   : {score_info.get('total_score', 0)} / 100")
    lines.append(f"Letter Grade     : Grade {score_info.get('letter_grade', 'F')}")
    lines.append(f"Risk Level       : {score_info.get('risk_level', 'N/A')}")
    lines.append(f"Total Findings   : {score_info.get('total_findings', 0)} Discovered Findings")
    lines.append("================================================================================")
    lines.append("")

    # 1. Executive Summary
    lines.append("[1] EXECUTIVE SUMMARY")
    lines.append("--------------------------------------------------------------------------------")
    lines.append(f"HTTP Status      : {headers_info.get('status_code', 'N/A')}")
    lines.append(f"Response Time    : {headers_info.get('response_time_ms', 0)} ms")
    lines.append(f"HTTPS Enforced   : {'YES' if https_info.get('uses_https') else 'NO'}")
    lines.append(f"Auto Redirection : {'YES' if https_info.get('redirects_to_https') else 'NO'}")
    lines.append(f"HSTS Header      : {'YES' if tls_info.get('hsts_present') else 'NO'}")
    lines.append(f"CMS Exposure     : {cms_info.get('cms_detected', 'None')}")
    lines.append(f"Disclosed CVEs   : {cve_info.get('total_cves', 0)} Disclosed Vulnerabilities")
    lines.append("")

    # 2. Technology Inventory
    lines.append("[2] TECHNOLOGY STACK & VERSION DISCLOSURE")
    lines.append("--------------------------------------------------------------------------------")
    for t in tech_info.get("detected_tech", []):
        exp_str = "[EXPOSED VERSION]" if t["version_exposed"] else "[Version Hidden]"
        lines.append(f"- {t['name']:<20} ({t['category']:<20}) -> {t['version']:<15} {exp_str}")
    lines.append("")

    # 3. Vulnerability Intelligence
    lines.append("[3] VULNERABILITY INTELLIGENCE & CVE MATCHES")
    lines.append("--------------------------------------------------------------------------------")
    vulns = cve_info.get("vulnerabilities", [])
    if not vulns:
        lines.append("No public CVE vulnerabilities mapped to detected software version banners.")
    else:
        for v in vulns:
            lines.append(f"• {v['cve_id']} ({v['severity']} Risk - CVSS {v['cvss']})")
            lines.append(f"  Target    : {v['tech']} {v['version']}")
            lines.append(f"  Summary   : {v['summary']}")
            lines.append(f"  Fix       : {v['fix']}")
            lines.append(f"  Reference : {v['reference']}")
            lines.append("")

    # 4. Security Headers Analysis
    lines.append("[4] SECURITY HEADERS AUDIT")
    lines.append("--------------------------------------------------------------------------------")
    for h_name, h_val in headers_info.get("headers_found", {}).items():
        status = "[ PASS ]" if h_val.get("present") else "[MISSING]"
        lines.append(f"{status:<10} {h_name}: {h_val.get('value')}")
    lines.append("")

    # 5. Cookie Security
    lines.append("[5] COOKIE SECURITY FLAGS")
    lines.append("--------------------------------------------------------------------------------")
    for c in cookies_info.get("cookies_details", []):
        sec_str = "Secure" if c["secure"] else "NO-Secure"
        http_str = "HttpOnly" if c["httponly"] else "NO-HttpOnly"
        lines.append(f"- {c['name']} (Domain: {c['domain']}) -> [{sec_str}] [{http_str}] [SameSite: {c['samesite']}]")
    lines.append("")

    # 6. Actionable Remediation Plan
    lines.append("[6] ACTIONABLE DEFENSIVE REMEDIATION PLAN")
    lines.append("--------------------------------------------------------------------------------")
    for idx, r in enumerate(score_info.get("recommendations", []), 1):
        lines.append(f"{idx}. [{r.get('severity', 'Medium')}] [{r['category']}] {r['issue']}")
        lines.append(f"   Fix: {r['fix']}")
        lines.append("")

    lines.append("================================================================================")
    lines.append("LEGAL DISCLAIMER: This security assessment report was generated automatically via")
    lines.append("non-intrusive public web configuration analysis for defensive purposes only.")
    lines.append("================================================================================")

    return "\n".join(lines)


class CorporatePDFReport(FPDF):
    """Corporate PDF generator matching SOC / VAPT platform standards."""
    def header(self):
        self.set_font("Helvetica", "B", 13)
        self.cell(0, 7, "ADVANCED DEFENSIVE WEBSITE SECURITY ASSESSMENT REPORT", border=False, new_x="LMARGIN", new_y="NEXT", align="L")
        self.set_font("Helvetica", "", 8.5)
        self.set_text_color(100, 116, 139)
        self.cell(0, 4, "Enterprise Security Posture & Vulnerability Intelligence Audit", border=False, new_x="LMARGIN", new_y="NEXT", align="L")
        self.ln(2)
        self.set_draw_color(203, 213, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(148, 163, 184)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}} - Advanced Defensive Security Assessment Tool", align="C")


def generate_pdf_report(analysis_results: Dict[str, Any]) -> bytes:
    """Generates corporate PDF report bytes using FPDF."""
    if not FPDF_AVAILABLE:
        raise RuntimeError("fpdf2 library is not installed.")

    url_info = analysis_results.get("url_info", {})
    score_info = analysis_results.get("score_info", {})
    headers_info = analysis_results.get("headers_info", {})
    https_info = analysis_results.get("https_info", {})
    ssl_info = analysis_results.get("ssl_info", {})
    cookies_info = analysis_results.get("cookies_info", {})
    tech_info = analysis_results.get("tech_info", {})
    cve_info = analysis_results.get("cve_info", {})

    pdf = CorporatePDFReport()
    pdf.alias_nb_pages()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    # Executive Banner
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 6, f"Target Host: {url_info.get('normalized_url', 'N/A')}", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.cell(0, 5, f"Assessment Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # Grade & Score Card Box
    pdf.set_fill_color(241, 245, 249)
    pdf.rect(10, pdf.get_y(), 190, 20, style="F")
    pdf.set_font("Helvetica", "B", 14)
    
    score = score_info.get("total_score", 0)
    grade = score_info.get("letter_grade", "F")
    
    if grade in ["A+", "A"]:
        pdf.set_text_color(16, 185, 129)
    elif grade in ["B", "C"]:
        pdf.set_text_color(2, 132, 199)
    elif grade == "D":
        pdf.set_text_color(245, 158, 11)
    else:
        pdf.set_text_color(239, 68, 68)

    pdf.cell(95, 20, f" Grade: {grade}  (Score: {score}/100)", align="L")
    pdf.cell(95, 20, f"Risk: {score_info.get('risk_level')}  ", align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    # Section 1: Tech Inventory Table
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 6, "1. Technology Inventory & Version Disclosure", new_x="LMARGIN", new_y="NEXT")
    
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_fill_color(226, 232, 240)
    pdf.cell(60, 6, "Technology", border=1, fill=True)
    pdf.cell(60, 6, "Category", border=1, fill=True)
    pdf.cell(70, 6, "Detected Version", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 8)
    for t in tech_info.get("detected_tech", []):
        v_str = f"{t['version']} (Exposed)" if t["version_exposed"] else "Version Hidden"
        pdf.cell(60, 5.5, t["name"], border=1)
        pdf.cell(60, 5.5, t["category"], border=1)
        pdf.cell(70, 5.5, v_str, border=1, new_x="LMARGIN", new_y="NEXT")

    pdf.ln(4)

    # Section 2: Vulnerability Intelligence Table
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(0, 6, "2. Vulnerability Intelligence & CVE Matches", new_x="LMARGIN", new_y="NEXT")

    vulns = [v for v in cve_info.get("vulnerabilities", []) if v["cve_id"] != "INFO-VER-01"]
    if not vulns:
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 5, "No high-risk public CVE vulnerabilities mapped to detected version strings.", new_x="LMARGIN", new_y="NEXT")
    else:
        for v in vulns:
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(239, 68, 68)
            pdf.cell(0, 5, f"[{v['severity']}] {v['cve_id']} (CVSS {v['cvss']}) - {v['tech']} {v['version']}", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(51, 65, 85)
            pdf.multi_cell(0, 4, f"Summary: {v['summary']}\nFix: {v['fix']}")
            pdf.ln(2)

    pdf.ln(3)

    # Section 3: Recommendations
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 6, "3. Defensive Remediation Plan", new_x="LMARGIN", new_y="NEXT")
    for idx, r in enumerate(score_info.get("recommendations", []), 1):
        pdf.set_font("Helvetica", "B", 8)
        pdf.cell(0, 4.5, f"{idx}. [{r.get('severity')}] {r['category']}: {r['issue']}", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 8)
        pdf.multi_cell(0, 4, f"Fix: {r['fix']}")
        pdf.ln(1.5)

    return bytes(pdf.output())
