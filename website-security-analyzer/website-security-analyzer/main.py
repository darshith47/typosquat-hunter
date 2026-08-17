"""
main.py - Modern Dark Mode Streamlit UI Application for Website Security Analyzer.
Defensive Security Configuration Analysis Tool.
"""

import time
import streamlit as st

from utils import validate_and_normalize_url, check_domain_reachability
from ssl_checker import get_ssl_certificate_info
from headers_checker import check_https_redirect, analyze_security_headers, check_public_config_files
from cookies_checker import analyze_cookies
from security_score import calculate_security_score
from report_generator import generate_txt_report, generate_pdf_report, FPDF_AVAILABLE

# Page Config
st.set_page_config(
    page_title="Website Security Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for Modern Dark Mode Interface & Aesthetics
CUSTOM_CSS = """
<style>
    /* Dark Theme Background & Fonts */
    .stApp {
        background-color: #0E1117;
        color: #E6E6E6;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }
    
    /* Header Banner Styling */
    .main-header {
        background: linear-gradient(135deg, #1E222D 0%, #161922 100%);
        border: 1px solid #2E3440;
        border-radius: 12px;
        padding: 24px;
        margin-bottom: 24px;
        box-shadow: 0 4px 20px rgba(0,0,0,0.3);
    }
    
    .main-title {
        color: #00D26A;
        font-size: 2.2rem;
        font-weight: 700;
        margin: 0;
        display: flex;
        align-items: center;
        gap: 12px;
    }
    
    .main-subtitle {
        color: #A0AAB8;
        font-size: 1.0rem;
        margin-top: 6px;
    }

    /* Metric Cards */
    .metric-card {
        background-color: #1E222D;
        border: 1px solid #2A2F3D;
        border-radius: 10px;
        padding: 16px;
        text-align: center;
        box-shadow: 0 2px 10px rgba(0,0,0,0.2);
    }
    .metric-value {
        font-size: 1.8rem;
        font-weight: 700;
        margin-top: 4px;
    }
    .metric-label {
        font-size: 0.85rem;
        color: #8C99A8;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }

    /* Score Badge Styling */
    .score-container {
        background: #161922;
        border-radius: 14px;
        padding: 20px;
        border: 1px solid #2E3440;
        text-align: center;
    }
    .score-display {
        font-size: 3.5rem;
        font-weight: 800;
        line-height: 1.1;
    }
    .grade-badge {
        display: inline-block;
        padding: 6px 18px;
        border-radius: 20px;
        font-weight: 600;
        font-size: 1.1rem;
        margin-top: 10px;
    }

    /* Header Pass/Fail Badges */
    .badge-pass {
        background-color: rgba(0, 210, 106, 0.15);
        color: #00D26A;
        border: 1px solid #00D26A;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.85rem;
    }
    .badge-missing {
        background-color: rgba(255, 69, 58, 0.15);
        color: #FF453A;
        border: 1px solid #FF453A;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.85rem;
    }

    /* Tab & Expander Styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: #1E222D;
        border-radius: 8px 8px 0 0;
        padding: 10px 18px;
        color: #C0C8D0;
    }
    .stTabs [aria-selected="true"] {
        background-color: #00D26A !important;
        color: #0E1117 !important;
        font-weight: 600;
    }
</style>
"""

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def render_header():
    """Renders top banner and title."""
    st.markdown("""
    <div class="main-header">
        <div class="main-title">🛡️ Website Security Analyzer</div>
        <div class="main-subtitle">
            Defensive Security Configuration & Header Audit Tool | Non-Intrusive Public Website Inspection
        </div>
    </div>
    """, unsafe_allow_html=True)


def run_analysis(raw_url: str):
    """Executes the analysis workflow with live progress updates."""
    progress_bar = st.progress(0, text="Initializing URL validation...")

    # Step 1: Validate URL syntax
    progress_bar.progress(15, text="🔍 Validating URL format & extracting hostname...")
    is_valid, url_info = validate_and_normalize_url(raw_url)

    if not is_valid:
        progress_bar.empty()
        st.error(f"❌ URL Validation Error: {url_info.get('error')}")
        return

    hostname = url_info["hostname"]
    normalized_url = url_info["normalized_url"]

    # Step 2: Domain reachability
    progress_bar.progress(30, text=f"🌐 Verifying DNS & network reachability for '{hostname}'...")
    is_reachable, reach_msg = check_domain_reachability(hostname, port=url_info["port"])
    
    if not is_reachable:
        progress_bar.empty()
        st.error(f"❌ Domain Reachability Failed: {reach_msg}")
        return

    # Step 3: HTTPS Redirection check
    progress_bar.progress(45, text="🔒 Inspecting HTTPS configuration & HTTP auto-redirection...")
    https_info = check_https_redirect(hostname)

    # Step 4: SSL Certificate check
    progress_bar.progress(60, text="📜 Retrieving SSL/TLS Certificate details...")
    ssl_info = get_ssl_certificate_info(hostname)

    # Step 5: Security Headers Analysis & Website Info
    progress_bar.progress(75, text="🛡️ Analyzing HTTP Security Headers & Response Metadata...")
    headers_info = analyze_security_headers(normalized_url)

    # Step 6: Cookie Security Analysis
    progress_bar.progress(85, text="🍪 Examining Cookie Security Flags (Secure, HttpOnly, SameSite)...")
    cookies_info = analyze_cookies(headers_info.get("raw_response"))

    # Step 7: Public Configuration Files
    progress_bar.progress(95, text="📁 Checking public configuration files (robots.txt, sitemap.xml)...")
    public_files_info = check_public_config_files(normalized_url)

    # Step 8: Calculate Security Score
    progress_bar.progress(100, text="✨ Computing final Security Score & Recommendations...")
    time.sleep(0.3)
    progress_bar.empty()

    score_info = calculate_security_score(
        https_info=https_info,
        headers_info=headers_info,
        ssl_info=ssl_info,
        cookies_info=cookies_info,
        public_files_info=public_files_info
    )

    consolidated_results = {
        "url_info": url_info,
        "https_info": https_info,
        "ssl_info": ssl_info,
        "headers_info": headers_info,
        "cookies_info": cookies_info,
        "public_files_info": public_files_info,
        "score_info": score_info
    }

    display_results(consolidated_results)


def display_results(results: Dict[str, Any]):
    """Displays structured results in modern dark UI layout."""
    url_info = results["url_info"]
    score_info = results["score_info"]
    headers_info = results["headers_info"]
    https_info = results["https_info"]
    ssl_info = results["ssl_info"]
    cookies_info = results["cookies_info"]
    public_files_info = results["public_files_info"]

    st.success(f"✅ Security Analysis Completed for: **{url_info['normalized_url']}**")

    # -------------------------------------------------------------
    # TOP ROW: Security Score Meter & Key Stats
    # -------------------------------------------------------------
    col_score, col_stats1, col_stats2, col_stats3 = st.columns([1.2, 1, 1, 1])

    with col_score:
        score = score_info["total_score"]
        grade = score_info["grade"]
        color = score_info["color"]

        st.markdown(f"""
        <div class="score-container">
            <div style="color: #A0AAB8; font-size: 0.9rem; text-transform: uppercase;">Security Score</div>
            <div class="score-display" style="color: {color};">{score}<span style="font-size: 1.5rem; color: #6C7A89;">/100</span></div>
            <div class="grade-badge" style="background-color: {color}22; color: {color}; border: 1px solid {color};">
                {score_info['badge']}
            </div>
        </div>
        """, unsafe_allow_html=True)

    with col_stats1:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">HTTPS Usage</div>
            <div class="metric-value" style="color: {'#00D26A' if https_info['uses_https'] else '#FF453A'};">
                {'Active 🔒' if https_info['uses_https'] else 'Missing ⚠️'}
            </div>
            <div style="font-size: 0.8rem; color: #8C99A8; margin-top: 4px;">
                {'Redirects Enabled' if https_info['redirects_to_https'] else 'No HTTP Redirection'}
            </div>
        </div>
        """, unsafe_allow_html=True)

    with col_stats2:
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">SSL Validity</div>
            <div class="metric-value" style="color: {'#00D26A' if ssl_info['has_ssl'] and not ssl_info['is_expired'] else '#FF453A'};">
                {f"{ssl_info['days_remaining']} Days" if ssl_info['has_ssl'] and not ssl_info['is_expired'] else 'Invalid'}
            </div>
            <div style="font-size: 0.8rem; color: #8C99A8; margin-top: 4px;">
                {ssl_info.get('issuer', 'N/A')[:22]}
            </div>
        </div>
        """, unsafe_allow_html=True)

    with col_stats3:
        pass_headers_count = sum(1 for h in headers_info.get("headers_found", {}).values() if h.get("present"))
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Security Headers</div>
            <div class="metric-value" style="color: {'#00D26A' if pass_headers_count >= 4 else '#FFB000'};">
                {pass_headers_count} / 6
            </div>
            <div style="font-size: 0.8rem; color: #8C99A8; margin-top: 4px;">
                Headers Configured
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # -------------------------------------------------------------
    # DETAILED TABS LAYOUT
    # -------------------------------------------------------------
    tab_overview, tab_headers, tab_ssl, tab_cookies, tab_files, tab_recs, tab_export = st.tabs([
        "📊 Overview & Web Info",
        "🛡️ Security Headers",
        "🔒 SSL Certificate",
        "🍪 Cookie Security",
        "📁 Public Config Files",
        "💡 Recommendations",
        "📥 Export Reports"
    ])

    # TAB 1: Overview & Web Info
    with tab_overview:
        st.subheader("Website Metadata & Response Characteristics")
        m_col1, m_col2, m_col3, m_col4 = st.columns(4)
        m_col1.metric("HTTP Status Code", str(headers_info.get("status_code", "N/A")))
        m_col2.metric("Response Time", f"{headers_info.get('response_time_ms', 0)} ms")
        m_col3.metric("Server Header", str(headers_info.get("server", "Not Specified")))
        m_col4.metric("Content-Type", str(headers_info.get("content_type", "Unknown")).split(";")[0])

        st.markdown("---")
        st.markdown("#### Section Scores Breakdown")
        scores = score_info["section_scores"]
        max_scores = score_info["max_section_scores"]

        sb1, sb2, sb3, sb4, sb5 = st.columns(5)
        sb1.progress(scores["https"] / max_scores["https"], text=f"HTTPS ({scores['https']}/{max_scores['https']} pts)")
        sb2.progress(scores["headers"] / max_scores["headers"], text=f"Headers ({scores['headers']}/{max_scores['headers']} pts)")
        sb3.progress(scores["ssl"] / max_scores["ssl"], text=f"SSL Cert ({scores['ssl']}/{max_scores['ssl']} pts)")
        sb4.progress(scores["cookies"] / max_scores["cookies"], text=f"Cookies ({scores['cookies']}/{max_scores['cookies']} pts)")
        sb5.progress(scores["public_files"] / max_scores["public_files"], text=f"Public Files ({scores['public_files']}/{max_scores['public_files']} pts)")

    # TAB 2: Security Headers
    with tab_headers:
        st.subheader("HTTP Security Headers Inspection")
        st.caption("Security headers tell browsers how to handle content, frames, scripts, and HTTPS enforcement.")

        headers_found = headers_info.get("headers_found", {})
        for h_name, h_data in headers_found.items():
            present = h_data.get("present", False)
            status_badge = '<span class="badge-pass">PASS</span>' if present else '<span class="badge-missing">MISSING</span>'
            
            with st.expander(f"{'✅' if present else '❌'} **{h_name}** — {h_data.get('risk_level')} Risk"):
                st.markdown(f"**Status:** {status_badge}", unsafe_allow_html=True)
                st.markdown(f"**Value:** `{h_data.get('value')}`")
                st.markdown(f"**Purpose:** {h_data.get('description')}")

    # TAB 3: SSL Certificate
    with tab_ssl:
        st.subheader("SSL / TLS Certificate Information")
        if not ssl_info.get("has_ssl"):
            st.error(f"❌ SSL Certificate Check Failed: {ssl_info.get('error', 'No SSL Certificate detected.')}")
        else:
            s_col1, s_col2 = st.columns(2)
            with s_col1:
                st.write(f"**Certificate Issuer:** {ssl_info.get('issuer')}")
                st.write(f"**Common Name (Subject):** {ssl_info.get('subject')}")
                st.write(f"**Certificate Version:** {ssl_info.get('version')}")
            with s_col2:
                st.write(f"**Issued Date:** {ssl_info.get('issued_date')}")
                st.write(f"**Expiration Date:** {ssl_info.get('expiration_date')}")
                st.write(f"**Days Remaining:** `{ssl_info.get('days_remaining')} days`")

            if ssl_info.get("is_expired"):
                st.error("⚠️ Warning: This SSL Certificate is EXPIRED!")
            elif ssl_info.get("days_remaining", 0) < 30:
                st.warning(f"⚠️ Warning: SSL Certificate expires in less than 30 days ({ssl_info.get('days_remaining')} days remaining).")

    # TAB 4: Cookie Security
    with tab_cookies:
        st.subheader("Cookie Security Flags Analysis")
        if not cookies_info.get("has_cookies"):
            st.info("ℹ️ No set cookies were detected in response headers for this page.")
        else:
            st.write(f"**Total Cookies Analyzed:** {cookies_info.get('total_cookies')}")
            st.write(f"**Overall Cookies Hygiene:** `{cookies_info.get('overall_status')}`")
            
            cookie_rows = []
            for c in cookies_info.get("cookies_details", []):
                cookie_rows.append({
                    "Cookie Name": c["name"],
                    "Domain": c["domain"],
                    "Secure Flag": "✅ Present" if c["secure"] else "❌ Missing",
                    "HttpOnly Flag": "✅ Present" if c["httponly"] else "❌ Missing",
                    "SameSite Attribute": c["samesite"],
                    "Status": "🛡️ Fully Secured" if c["is_fully_secured"] else f"⚠️ Missing: {', '.join(c['missing_flags'])}"
                })
            st.dataframe(cookie_rows, use_container_width=True)

    # TAB 5: Public Configuration Files
    with tab_files:
        st.subheader("Public Administrative Configuration Files")
        st.caption("Checks if standard indexer files (robots.txt, sitemap.xml) are publicly accessible.")

        p_col1, p_col2 = st.columns(2)
        with p_col1:
            r_data = public_files_info.get("robots.txt", {})
            st.markdown("#### `robots.txt`")
            if r_data.get("found"):
                st.success(f"✅ Found (`HTTP 200`)")
                st.markdown(f"**URL:** [{r_data.get('url')}]({r_data.get('url')})")
            else:
                st.warning(f"⚠️ Not Found (`HTTP {r_data.get('status_code', 'N/A')}`)")
                st.caption("Having a robots.txt helps manage web crawler traffic.")

        with p_col2:
            s_data = public_files_info.get("sitemap.xml", {})
            st.markdown("#### `sitemap.xml`")
            if s_data.get("found"):
                st.success(f"✅ Found (`HTTP 200`)")
                st.markdown(f"**URL:** [{s_data.get('url')}]({s_data.get('url')})")
            else:
                st.warning(f"⚠️ Not Found (`HTTP {s_data.get('status_code', 'N/A')}`)")
                st.caption("Sitemap provides indexer guidance for website structure.")

    # TAB 6: Recommendations
    with tab_recs:
        st.subheader("Actionable Defensive Recommendations")
        recs = score_info.get("recommendations", [])
        if not recs:
            st.balloons()
            st.success("🎉 Outstanding! No critical defensive configuration issues were detected.")
        else:
            for idx, r in enumerate(recs, 1):
                st.markdown(f"##### {idx}. [{r['category']}] {r['issue']}")
                st.info(f"💡 **Recommended Fix:** {r['fix']}")

    # TAB 7: Export Reports
    with tab_export:
        st.subheader("Export Security Audit Reports")
        st.write("Generate clean reports for documentation, team sharing, or project portfolio inclusion.")

        txt_report = generate_txt_report(results)
        
        down_col1, down_col2 = st.columns(2)
        with down_col1:
            st.download_button(
                label="📄 Download TXT Report",
                data=txt_report,
                file_name=f"security_report_{url_info['hostname']}.txt",
                mime="text/plain",
                use_container_width=True
            )

        with down_col2:
            try:
                pdf_bytes = generate_pdf_report(results)
                st.download_button(
                    label="📕 Download PDF Report",
                    data=pdf_bytes,
                    file_name=f"security_report_{url_info['hostname']}.pdf",
                    mime="application/pdf",
                    use_container_width=True
                )
            except Exception as e:
                st.warning(f"PDF export notice: {str(e)}")


def main():
    render_header()

    # Sidebar Options & Examples
    st.sidebar.title("⚙️ Controls & Examples")
    st.sidebar.markdown("Click any example or enter a target URL:")

    example_url = ""
    if st.sidebar.button("🌐 Test Example: google.com"):
        example_url = "https://google.com"
    elif st.sidebar.button("🌐 Test Example: github.com"):
        example_url = "https://github.com"
    elif st.sidebar.button("🌐 Test Example: example.com"):
        example_url = "https://example.com"

    st.sidebar.markdown("---")
    st.sidebar.info("""
    **Defensive Security Notice:**
    This tool performs non-intrusive public configuration checks (HTTP headers, SSL info, cookie flags).
    It does **not** perform vulnerability exploitation, brute-forcing, or port scanning.
    """)

    # Main Input Box
    target_url = st.text_input(
        "Enter Target Website URL:",
        value=example_url if example_url else "https://example.com",
        placeholder="e.g. https://yourwebsite.com",
        help="Type or paste any publicly accessible HTTP/HTTPS domain or URL."
    )

    analyze_btn = st.button("🚀 Analyze Website Security", type="primary", use_container_width=True)

    if analyze_btn or example_url:
        if target_url:
            run_analysis(target_url)
        else:
            st.warning("Please enter a valid website URL to analyze.")


if __name__ == "__main__":
    main()
