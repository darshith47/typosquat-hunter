"""
main.py - Commercial-Grade Enterprise Website Security Assessment Platform.
Features 11-page Navigation System, Risk Analytics, CVE Intelligence with Search, Letter Grades (A+ to F), and PDF Exporters.
Defensive Website Security Assessment Platform.
"""

import time
from typing import Dict, Any, List
import streamlit as st
import pandas as pd

from ui_components import (
    inject_enterprise_styles,
    render_banner,
    render_metric_widget,
    get_badge_html,
    PRIMARY_BLUE,
    SUCCESS_EMERALD,
    WARNING_AMBER,
    DANGER_CRIMSON,
    INFO_SLATE
)

from utils import validate_and_normalize_url, check_domain_reachability
from ssl_checker import get_ssl_certificate_info
from headers_checker import check_https_redirect, analyze_security_headers, check_public_config_files
from cookies_checker import analyze_cookies
from tech_detector import detect_technology_stack
from cms_checker import check_cms_exposure
from tls_checker import check_tls_configuration
from cve_lookup import get_vulnerabilities_for_stack, filter_vulnerabilities
from security_score import calculate_security_score
from report_generator import generate_txt_report, generate_pdf_report, FPDF_AVAILABLE

# Page Configuration
st.set_page_config(
    page_title="Enterprise Website Security Assessment Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

inject_enterprise_styles()


def run_full_assessment(raw_url: str) -> Dict[str, Any]:
    """Executes full defensive security assessment pipeline."""
    progress_bar = st.progress(0, text="Initializing target validation...")

    # Step 1: Validate URL syntax
    progress_bar.progress(10, text="Validating URL syntax & domain reachability...")
    is_valid, url_info = validate_and_normalize_url(raw_url)
    if not is_valid:
        progress_bar.empty()
        st.error(f"URL Error: {url_info.get('error')}")
        return {}

    hostname = url_info["hostname"]
    normalized_url = url_info["normalized_url"]

    is_reachable, reach_msg = check_domain_reachability(hostname, port=url_info["port"])
    if not is_reachable:
        progress_bar.empty()
        st.error(f"Domain Reachability Failed: {reach_msg}")
        return {}

    # Step 2: HTTPS & Headers
    progress_bar.progress(25, text="Auditing HTTPS redirection & Security Headers...")
    https_info = check_https_redirect(hostname)
    headers_info = analyze_security_headers(normalized_url)

    # Step 3: SSL & TLS
    progress_bar.progress(45, text="Inspecting SSL Certificate & TLS Protocol Configuration...")
    ssl_info = get_ssl_certificate_info(hostname)
    tls_info = check_tls_configuration(hostname, headers_info.get("raw_response_headers", {}))

    # Step 4: Cookies
    progress_bar.progress(60, text="Auditing Cookie Security Flags (Secure, HttpOnly, SameSite)...")
    cookies_info = analyze_cookies(headers_info.get("raw_response"))

    # Step 5: Tech Fingerprinting & CMS
    progress_bar.progress(75, text="Fingerprinting Technology Stack & Version Banners...")
    tech_info = detect_technology_stack(headers_info.get("raw_response"))
    cms_info = check_cms_exposure(normalized_url)
    public_files_info = check_public_config_files(normalized_url)

    # Step 6: Vulnerability Intelligence (CVE mapping)
    progress_bar.progress(90, text="Querying Vulnerability Intelligence (CVE Database)...")
    cve_info = get_vulnerabilities_for_stack(tech_info.get("detected_tech", []))

    # Step 7: Score Engine & Recommendations
    progress_bar.progress(100, text="Computing Security Score & Risk Model...")
    time.sleep(0.2)
    progress_bar.empty()

    score_info = calculate_security_score(
        https_info=https_info,
        headers_info=headers_info,
        ssl_info=ssl_info,
        cookies_info=cookies_info,
        public_files_info=public_files_info,
        tech_info=tech_info,
        cms_info=cms_info,
        tls_info=tls_info,
        cve_info=cve_info
    )

    return {
        "url_info": url_info,
        "https_info": https_info,
        "ssl_info": ssl_info,
        "headers_info": headers_info,
        "cookies_info": cookies_info,
        "public_files_info": public_files_info,
        "tech_info": tech_info,
        "cms_info": cms_info,
        "tls_info": tls_info,
        "cve_info": cve_info,
        "score_info": score_info
    }


# ==============================================================================
# VIEW PAGES
# ==============================================================================

def view_landing_page():
    """1. Landing Page View"""
    render_banner(
        "Enterprise Website Security Assessment Platform",
        "Commercial-Grade Defensive Security Posture Audit & Vulnerability Intelligence Platform"
    )

    st.markdown("""
    ### Executive Product Overview
    The **Enterprise Website Security Assessment Platform** delivers passive, non-intrusive security configuration auditing, technology stack fingerprinting, and vulnerability intelligence mapping for SOC Analysts, Security Consultants, and VAPT Teams.

    ---
    """)

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("""
        #### 🎯 Core Capabilities
        - **HTTPS & TLS Health**: Enforces transport layer security and inspects HSTS preloading.
        - **HTTP Security Headers**: Audits CSP, HSTS, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
        - **Technology Stack Fingerprinting**: Detects Web Servers, Languages, CMS platforms, and Version Banners.
        - **Vulnerability Intelligence**: Maps exposed version strings to public CVE records with CVSS scores.
        - **Cookie Flags Audit**: Verifies `Secure`, `HttpOnly`, and `SameSite` flags.
        - **Commercial PDF Exporters**: Generates corporate-ready executive reports.
        """)

    with col2:
        st.markdown("""
        #### 🛡️ Defensive Scope & Ethical Boundaries
        - **Non-Intrusive & Passive**: Operates strictly via public HTTP configuration inspection.
        - **Zero Exploitation**: Does NOT execute payloads, SQL injection, XSS, or brute forcing.
        - **Zero Directory Fuzzing**: Only verifies standard indexer assets (`robots.txt`, `sitemap.xml`).
        - **Auditing Integrity**: Designed for authorized defensive risk management.
        """)

    st.markdown("---")
    st.info("👈 Select **'Target Assessment'** in the navigation sidebar to start a security assessment.")


def view_assessment():
    """2. Target Assessment Execution View"""
    render_banner("Target Assessment Launcher", "Enter a target URL to initiate an automated security configuration scan.")

    ex_url = ""
    col_ex1, col_ex2, col_ex3 = st.columns(3)
    if col_ex1.button("🌐 Test Target: google.com", use_container_width=True):
        ex_url = "https://google.com"
    if col_ex2.button("🌐 Test Target: github.com", use_container_width=True):
        ex_url = "https://github.com"
    if col_ex3.button("🌐 Test Target: example.com", use_container_width=True):
        ex_url = "https://example.com"

    target_input = st.text_input("Enter Target Website URL:", value=ex_url if ex_url else "https://example.com", placeholder="https://yourcompany.com")

    if st.button("🚀 Execute Security Assessment", type="primary", use_container_width=True) or ex_url:
        if target_input:
            with st.spinner("Analyzing target website posture..."):
                st.session_state["results"] = run_full_assessment(target_input)
                if st.session_state["results"]:
                    st.success("Assessment Completed Successfully! Navigate using the sidebar to inspect findings.")


def view_dashboard(results: Dict[str, Any]):
    """3. Executive Dashboard View"""
    render_banner("Executive Security Dashboard", f"Security Posture Overview for {results['url_info']['normalized_url']}")

    score_info = results["score_info"]
    cve_info = results["cve_info"]
    ssl_info = results["ssl_info"]
    tls_info = results["tls_info"]

    # Metric Row 1: Grade, Score, Risk Level, Total Findings
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        render_metric_widget("Letter Grade", f"Grade {score_info['letter_grade']}", "Commercial Grade Rating", score_info["color"])
    with m2:
        render_metric_widget("Security Score", f"{score_info['total_score']} / 100", "Weighted Posture Score", score_info["color"])
    with m3:
        render_metric_widget("Risk Classification", score_info["risk_level"], "Overall Impact Assessment", score_info["color"])
    with m4:
        render_metric_widget("Total Findings", str(score_info["total_findings"]), "Discovered Posture Issues", DANGER_CRIMSON if score_info["total_findings"] > 0 else SUCCESS_EMERALD)

    st.markdown("<br>", unsafe_allow_html=True)

    # Metric Row 2: Severities Breakdown
    s1, s2, s3, s4 = st.columns(4)
    fc = score_info["findings_counts"]
    with s1:
        render_metric_widget("Critical Findings", str(fc["Critical"]), "Requires Immediate Fix", DANGER_CRIMSON)
    with s2:
        render_metric_widget("High Findings", str(fc["High"]), "Significant Vulnerability", WARNING_AMBER)
    with s3:
        render_metric_widget("Medium Findings", str(fc["Medium"]), "Moderate Impact Issue", PRIMARY_BLUE)
    with s4:
        render_metric_widget("SSL & TLS Status", tls_info["tls_health_status"], f"{ssl_info.get('days_remaining', 0)} Days Remaining", SUCCESS_EMERALD if tls_info["tls_health_status"] == "STRONG" else WARNING_AMBER)


def view_risk_analytics(results: Dict[str, Any]):
    """4. Risk Analytics View"""
    render_banner("Risk Analytics & Posture Metrics", "Visual Severity Breakdown and Section Score Metrics")

    score_info = results["score_info"]
    fc = score_info["findings_counts"]
    sec_scores = score_info["section_scores"]

    col_chart1, col_chart2 = st.columns(2)

    with col_chart1:
        st.markdown("#### Severity Distribution Breakdown")
        df_fc = pd.DataFrame({
            "Severity": list(fc.keys()),
            "Count": list(fc.values())
        })
        st.bar_chart(df_fc.set_index("Severity"))

    with col_chart2:
        st.markdown("#### Section Score Breakdown (pts)")
        df_sec = pd.DataFrame({
            "Section": list(sec_scores.keys()),
            "Score": list(sec_scores.values())
        })
        st.bar_chart(df_sec.set_index("Section"))


def view_tech_detection(results: Dict[str, Any]):
    """5. Technology Detection View"""
    render_banner("Technology Stack & Version Disclosure", "Fingerprinted Web Servers, Runtimes, CMS, and Version Banners")

    tech_info = results["tech_info"]
    tech_list = tech_info.get("detected_tech", [])

    if not tech_list:
        st.info("No specific technology stack banners were fingerprinted.")
        return

    st.markdown("#### Detected Technology Matrix")
    df_tech = []
    for t in tech_list:
        df_tech.append({
            "Technology": t["name"],
            "Category": t["category"],
            "Detected Version": t["version"],
            "Version Banner Disclosure": "EXPOSED" if t["version_exposed"] else "Hidden / Suppressed"
        })
    st.dataframe(pd.DataFrame(df_tech), use_container_width=True)


def view_tls_ssl(results: Dict[str, Any]):
    """6. TLS & SSL Analysis View"""
    render_banner("TLS Protocols & SSL Certificate Health", "Transport Layer Encryption, Certificate Chain, and HSTS Preloading")

    ssl_info = results["ssl_info"]
    tls_info = results["tls_info"]
    https_info = results["https_info"]

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### SSL Certificate Details")
        st.write(f"**Certificate Issuer:** `{ssl_info.get('issuer')}`")
        st.write(f"**Common Name (Subject):** `{ssl_info.get('subject')}`")
        st.write(f"**Issue Date:** `{ssl_info.get('issued_date')}`")
        st.write(f"**Expiration Date:** `{ssl_info.get('expiration_date')}`")
        st.write(f"**Days Remaining:** `{ssl_info.get('days_remaining')} days`")

    with c2:
        st.markdown("#### TLS Protocol & HSTS Configuration")
        st.write(f"**Supported TLS Protocols:** `{', '.join(tls_info.get('supported_tls_versions', []))}`")
        st.write(f"**HTTPS Auto-Redirect:** `{'Enabled' if https_info.get('redirects_to_https') else 'Disabled'}`")
        st.write(f"**HSTS Header Active:** `{'Yes' if tls_info.get('hsts_present') else 'No'}`")
        st.write(f"**HSTS Preloaded:** `{'Yes' if tls_info.get('hsts_preload') else 'No'}`")


def view_headers(results: Dict[str, Any]):
    """7. Security Headers View"""
    render_banner("HTTP Security Headers Analysis", "Inspection of HTTP Response Headers (CSP, HSTS, X-Frame-Options, etc.)")

    headers_found = results["headers_info"].get("headers_found", {})
    header_rows = []
    for h_name, h_data in headers_found.items():
        header_rows.append({
            "Header Name": h_name,
            "Status": "PRESENT" if h_data["present"] else "MISSING",
            "Header Value": h_data["value"],
            "Severity": h_data["risk_level"],
            "Purpose": h_data["description"]
        })
    st.dataframe(pd.DataFrame(header_rows), use_container_width=True)


def view_cookies(results: Dict[str, Any]):
    """8. Cookie Security View"""
    render_banner("Cookie Security Flag Analysis", "Evaluation of Secure, HttpOnly, and SameSite Attribute Flags")

    cookies_info = results["cookies_info"]
    if not cookies_info.get("has_cookies"):
        st.info("No set cookies were detected in HTTP response headers.")
        return

    st.dataframe(pd.DataFrame(cookies_info.get("cookies_details", [])), use_container_width=True)


def view_cms(results: Dict[str, Any]):
    """9. CMS Exposure View"""
    render_banner("CMS Exposure & Public Directory Audit", "Inspection of Public CMS Endpoints (WordPress, Drupal, Joomla)")

    cms_info = results["cms_info"]
    st.write(f"**Detected CMS Brand:** `{cms_info.get('cms_detected')}`")

    exposed = cms_info.get("exposed_paths", [])
    if not exposed:
        st.success("No public CMS administrative endpoints disclosed.")
    else:
        st.dataframe(pd.DataFrame(exposed), use_container_width=True)


def view_vulnerability_intelligence(results: Dict[str, Any]):
    """10. Vulnerability Intelligence View (Searchable & Sortable CVE Table)"""
    render_banner("Vulnerability Intelligence Module", "Mapped Public CVE Records with CVSS Scores and Remediation Advice")

    cve_info = results["cve_info"]
    vuln_list = cve_info.get("vulnerabilities", [])

    if not vuln_list:
        st.success("No publicly disclosed CVE vulnerabilities mapped to the detected software version banners.")
        return

    # Search & Filter Controls
    col_q, col_sev = st.columns([2, 1])
    query = col_q.text_input("🔍 Search CVE ID, Tech, or Keyword:", placeholder="e.g. CVE-2021, Apache, PHP")
    sev_filter = col_sev.multiselect("Severity Filter:", ["Critical", "High", "Medium", "Low", "Informational"], default=["Critical", "High", "Medium", "Low", "Informational"])

    filtered_vulns = filter_vulnerabilities(vuln_list, query=query, severity_filters=sev_filter)

    st.markdown(f"Showing **{len(filtered_vulns)}** mapped vulnerabilities:")

    for v in filtered_vulns:
        sev_html = get_badge_html(v["severity"], v["severity"])
        with st.expander(f"🔴 **{v['cve_id']}** — {v['tech']} {v['version']} (CVSS {v['cvss']})"):
            st.markdown(f"**Severity:** {sev_html}", unsafe_allow_html=True)
            st.markdown(f"**Published Date:** `{v['published']}`")
            st.markdown(f"**Summary:** {v['summary']}")
            st.markdown(f"**Recommended Fix:** `{v['fix']}`")
            st.markdown(f"**Reference URL:** [{v['reference']}]({v['reference']})")


def view_report_generation(results: Dict[str, Any]):
    """11. Report Generation View"""
    render_banner("Corporate Report Exporters", "Generate Executive PDF and TXT Assessment Documentation")

    txt_report = generate_txt_report(results)
    c1, c2 = st.columns(2)
    with c1:
        st.download_button("📄 Download TXT Report", data=txt_report, file_name=f"security_report_{results['url_info']['hostname']}.txt", mime="text/plain", use_container_width=True)
    with c2:
        try:
            pdf_bytes = generate_pdf_report(results)
            st.download_button("📕 Download Corporate PDF Report", data=pdf_bytes, file_name=f"security_report_{results['url_info']['hostname']}.pdf", mime="application/pdf", use_container_width=True)
        except Exception as e:
            st.warning(f"PDF Export Notice: {str(e)}")


def view_about():
    """12. About & Methodology View"""
    render_banner("About Platform & Scoring Methodology", "Technical Architecture, Risk Model, and Legal Scope Statement")

    st.markdown("""
    ### Commercial Letter Grade Model
    - **Grade A+ (95–100)**: Exceptional Defensive Posture (0 High/Critical Findings).
    - **Grade A  (90–94)**: Strong Defensive Posture (Low Risk).
    - **Grade B  (80–89)**: Adequate Posture (Minor Warnings).
    - **Grade C  (70–79)**: Moderate Risk (Medium Impact Issues).
    - **Grade D  (50–69)**: High Risk (Version Disclosures / Missing Headers).
    - **Grade F  (Below 50)**: Critical Risk (Active Disclosed CVEs / Unencrypted HTTP).

    ---
    ### Legal Scope & Ethical Principles
    This application strictly performs non-intrusive, passive HTTP configuration auditing. It does NOT attempt exploitation, brute forcing, or unauthorized payload delivery.
    """)


# ==============================================================================
# MAIN NAVIGATION CONTROLLER
# ==============================================================================

def main():
    st.sidebar.title("🛡️ Enterprise Navigation")

    nav_option = st.sidebar.radio(
        "Select View:",
        [
            "🏠 Landing Page",
            "🎯 Target Assessment",
            "📊 Executive Dashboard",
            "📈 Risk Analytics",
            "💻 Technology Detection",
            "🔒 TLS & SSL Analysis",
            "🛡️ Security Headers",
            "🍪 Cookie Security",
            "📁 CMS Exposure",
            "⚠️ Vulnerability Intelligence",
            "📥 Report Generation",
            "ℹ️ About & Methodology"
        ]
    )

    st.sidebar.markdown("---")

    # Check if scan results exist in session
    results = st.session_state.get("results")

    if nav_option == "🏠 Landing Page":
        view_landing_page()
    elif nav_option == "🎯 Target Assessment":
        view_assessment()
    elif nav_option == "ℹ️ About & Methodology":
        view_about()
    else:
        if not results:
            st.warning("⚠️ No target assessment results found in session. Please run a target scan under '🎯 Target Assessment' first.")
            view_assessment()
        else:
            if nav_option == "📊 Executive Dashboard":
                view_dashboard(results)
            elif nav_option == "📈 Risk Analytics":
                view_risk_analytics(results)
            elif nav_option == "💻 Technology Detection":
                view_tech_detection(results)
            elif nav_option == "🔒 TLS & SSL Analysis":
                view_tls_ssl(results)
            elif nav_option == "🛡️ Security Headers":
                view_headers(results)
            elif nav_option == "🍪 Cookie Security":
                view_cookies(results)
            elif nav_option == "📁 CMS Exposure":
                view_cms(results)
            elif nav_option == "⚠️ Vulnerability Intelligence":
                view_vulnerability_intelligence(results)
            elif nav_option == "📥 Report Generation":
                view_report_generation(results)


if __name__ == "__main__":
    main()
