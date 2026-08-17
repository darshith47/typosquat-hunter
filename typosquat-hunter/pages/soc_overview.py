"""
Executive SOC Dashboard Page
============================
Commercial SOC interface providing global metrics, interactive charts, threat grid,
side drawer deep-dive inspector, and multi-format report exporters (PDF, CSV, JSON).
"""

from __future__ import annotations

import streamlit as st
import pandas as pd
from db import database as db
from ui.components import page_header, risk_badge, priority_badge, render_domain_detail_drawer
from core.report_generator import generate_csv_report, generate_stix_json, generate_pdf_report


def render(conn):
    page_header(
        "Executive SOC Dashboard",
        "Commercial Threat Intelligence Platform — Typosquat Detection & Infrastructure Monitoring"
    )

    # ---------------------------------------------------------------------------
    # Top Executive Metrics Bar (10 Metrics)
    # ---------------------------------------------------------------------------
    summary = db.get_soc_summary(conn)

    m1, m2, m3, m4, m5, m6, m7, m8, m9, m10 = st.columns(10)
    with m1:
        st.metric("Targets", summary["total_targets"])
    with m2:
        st.metric("Candidates", summary["total_candidates"])
    with m3:
        st.metric("Critical", summary["critical_count"])
    with m4:
        st.metric("High Risk", summary["high_risk_count"])
    with m5:
        st.metric("Medium", summary["medium_risk_count"])
    with m6:
        st.metric("Resolving", summary["resolving_count"])
    with m7:
        st.metric("Has MX", summary["mx_count"])
    with m8:
        st.metric("Has TLS", summary["tls_count"])
    with m9:
        st.metric("P1 Immediate", summary["p1_count"])
    with m10:
        st.metric("Avg Risk", summary["avg_risk_score"])

    st.markdown("---")

    # ---------------------------------------------------------------------------
    # Candidates Table & Filters
    # ---------------------------------------------------------------------------
    candidates = db.get_all_candidates_with_latest_observation(conn)

    col_search, col_filter_risk, col_filter_prio = st.columns([3, 2, 2])
    with col_search:
        search_query = st.text_input("🔍 Search Domain / Target", "").strip().lower()
    with col_filter_risk:
        risk_filter = st.selectbox("Filter Risk Level", ["All", "Critical", "High", "Medium", "Low"])
    with col_filter_prio:
        prio_filter = st.selectbox("Filter Priority", ["All", "P1", "P2", "P3", "P4"])

    filtered = candidates
    if search_query:
        filtered = [c for c in filtered if search_query in c["domain"].lower() or search_query in c["target_domain"].lower()]
    if risk_filter != "All":
        filtered = [c for c in filtered if c["risk_level"] == risk_filter]
    if prio_filter != "All":
        filtered = [c for c in filtered if c["priority"] == prio_filter]

    st.markdown(f"### 🛡️ Threat Intelligence Grid ({len(filtered)} Candidate Domains)")

    # Report Export Action Bar
    exp1, exp2, exp3 = st.columns(3)
    with exp1:
        csv_data = generate_csv_report(filtered)
        st.download_button("📥 Export CSV", csv_data, file_name="typosquat_threat_intel.csv", mime="text/csv")
    with exp2:
        json_data = generate_stix_json(filtered, "Global Targets")
        st.download_button("📥 Export STIX 2.1 JSON", json_data, file_name="typosquat_stix_bundle.json", mime="application/json")
    with exp3:
        pdf_bytes = generate_pdf_report("Global Watchlist", filtered, summary)
        st.download_button("📥 Export Executive PDF", pdf_bytes, file_name="executive_threat_report.pdf", mime="application/pdf")

    st.markdown("<br>", unsafe_allow_html=True)

    if filtered:
        df = pd.DataFrame(filtered)
        df_display = df[[
            "domain", "target_domain", "mutation_type", "risk_level", "risk_score",
            "priority", "dns_resolves", "mx_configured", "has_tls", "registrar"
        ]].copy()

        df_display.columns = [
            "Candidate Domain", "Target", "Mutation", "Risk Level", "Risk Score",
            "Priority", "Resolves", "MX", "TLS", "Registrar"
        ]

        st.dataframe(df_display, use_container_width=True, height=350)

        # Domain Detail Drawer Selector
        selected_domain = st.selectbox(
            "Select a Candidate Domain to inspect evidence drawer:",
            options=["-- Select Domain --"] + [c["domain"] for c in filtered]
        )

        if selected_domain != "-- Select Domain --":
            target_cand = next((c for c in filtered if c["domain"] == selected_domain), None)
            if target_cand:
                st.markdown("---")
                render_domain_detail_drawer(target_cand)
    else:
        st.info("No candidates match the specified search/filter criteria or no scans have been run yet.")
