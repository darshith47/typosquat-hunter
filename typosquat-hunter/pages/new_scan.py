"""
New Threat Scan Portal
======================
Initiates live typosquat lookalike candidate generation, multi-vector active intelligence gathering
(DNS, TLS, RDAP, Infrastructure, Threat Intel, MITRE), real-time progress telemetry, and instant triage.
"""

from __future__ import annotations

import time
import streamlit as st
import pandas as pd

from db import database as db
from core.permutation import generate_permutations
from core.dns_checker import check_dns
from core.rdap_checker import check_rdap
from core.tls_checker import check_tls
from core.infrastructure import analyze_infrastructure
from core.threat_intel import evaluate_threat_intelligence
from core.similarity import compute_similarity
from core.risk import compute_risk
from core.confidence import compute_confidence
from core.priority import compute_priority
from core.mitre import get_mitre_mapping
from core.recommendations import generate_recommendations
from ui.components import page_header


def render(conn):
    page_header(
        "New Target Scan Portal",
        "Generate lookalike candidate domains and perform active multi-vector threat intelligence collection."
    )

    col1, col2 = st.columns([3, 2])
    with col1:
        target_domain = st.text_input("🎯 Enter Target Domain (e.g. paypal.com, google.com):", "paypal.com").strip().lower()
    with col2:
        max_cands = st.slider("Max Candidates Limit", min_value=5, max_value=50, value=15)

    st.markdown("##### Select Attack Mutation Vectors:")
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.checkbox("Homoglyph", value=True)
        st.checkbox("Bitsquatting", value=True)
    with c2:
        st.checkbox("Keyboard Distance", value=True)
        st.checkbox("Hyphenation", value=True)
    with c3:
        st.checkbox("Prefix / Suffix", value=True)
        st.checkbox("TLD Swap", value=True)
    with c4:
        st.checkbox("Subdomain Injection", value=True)
        st.checkbox("Deletion / Transposition", value=True)

    if st.button("🚀 Launch Multi-Vector Threat Intelligence Scan", type="primary", use_container_width=True):
        if not target_domain or "." not in target_domain:
            st.error("Please enter a valid target domain (e.g. paypal.com).")
            return

        target_id = db.upsert_target(conn, target_domain)
        scan_id = db.create_scan(conn, target_id)

        st.markdown("---")
        st.markdown("### ⚡ Live Intelligence Collection Pipeline")
        progress_bar = st.progress(0)
        status_text = st.empty()
        log_expander = st.expander("📜 Live Scan Log Telemetry", expanded=True)

        logs = []

        def log(msg: str):
            logs.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            log_expander.code("\n".join(logs), language="text")

        log(f"Initiating scan for target domain: {target_domain}")
        status_text.text("Generating candidate permutations...")
        
        candidates = generate_permutations(target_domain, max_per_technique=5)[:max_cands]
        log(f"Generated {len(candidates)} candidate mutations using 15+ attack surface techniques.")
        progress_bar.progress(20)

        resolving_count = 0
        high_risk_count = 0
        critical_count = 0
        p1_count = 0

        total = len(candidates)
        for idx, cand in enumerate(candidates):
            c_domain = cand["domain"]
            m_type = cand["mutation_type"]

            pct = int(20 + ((idx + 1) / total) * 75)
            progress_bar.progress(pct)
            status_text.text(f"Scanning candidate ({idx+1}/{total}): {c_domain}")
            log(f"Analyzing {c_domain} ({m_type})...")

            # 1. DNS Lookup
            dns_data = check_dns(c_domain)
            if dns_data["resolves"]:
                resolving_count += 1
                log(f"  -> RESOLVES: IPs = {dns_data['ip_addresses']}")

            # 2. RDAP Lookup
            rdap_data = check_rdap(c_domain)

            # 3. TLS Handshake
            tls_data = check_tls(c_domain)

            # 4. Infrastructure & GeoIP
            infra_data = analyze_infrastructure(dns_data.get("ip_addresses", []))

            # 5. Threat Intel
            intel_data = evaluate_threat_intelligence(c_domain, dns_data.get("ip_addresses", []), c_domain.split('.')[-1])

            # 6. Similarity
            sim_data = compute_similarity(target_domain, c_domain, m_type)

            # 7. Risk & Confidence
            risk_data = compute_risk(dns_data, rdap_data, tls_data, sim_data["score"], intel_data)
            conf_data = compute_confidence(dns_data, rdap_data, tls_data)
            prio_data = compute_priority(risk_data["level"], dns_data)
            mitre_data = get_mitre_mapping(dns_data, tls_data, risk_data["level"])
            recs_data = generate_recommendations(c_domain, risk_data["level"], dns_data, tls_data, rdap_data)

            if risk_data["level"] == "Critical":
                critical_count += 1
            if risk_data["level"] in ["Critical", "High"]:
                high_risk_count += 1
            if prio_data["priority"] == "P1":
                p1_count += 1

            # Save Observation into SQLite Database
            db.save_candidate_observation(
                conn, target_id, scan_id, c_domain, m_type,
                dns_data, rdap_data, tls_data, sim_data,
                risk_data, conf_data, prio_data, infra_data,
                intel_data, mitre_data, recs_data
            )

        db.complete_scan(conn, scan_id, total, resolving_count, high_risk_count, critical_count, p1_count)
        progress_bar.progress(100)
        status_text.text("✅ Multi-Vector Threat Intelligence Scan Completed!")
        log("Scan completed and observations saved to persistent SQLite database.")

        st.success(f"Successfully evaluated {total} candidate domains. {resolving_count} resolving infrastructure targets identified.")
