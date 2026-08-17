"""
Enterprise Typosquat Domain Hunter & Threat Intelligence Platform
===================================================================
Main Streamlit Application Entry Point
"""

from __future__ import annotations

import streamlit as st
from db.database import initialize_db, get_connection
from ui.styles import GLOBAL_CSS
from pages import soc_overview, new_scan

# Page Configuration
st.set_page_config(
    page_title="Typosquat Hunter — Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Apply Global CSS Styles
st.markdown(GLOBAL_CSS, unsafe_allow_html=True)

# Initialize Database Schema & Get Connection
initialize_db()
conn = get_connection()

# Sidebar Navigation
st.sidebar.markdown(
    """
    <div style="padding: 0.5rem 0; margin-bottom: 1rem;">
        <div style="font-size: 1.3rem; font-weight: 800; color: #4F8EF7; letter-spacing: -0.5px;">🛡️ TYPOSQUAT HUNTER</div>
        <div style="font-size: 0.75rem; color: #94A3B8; font-weight: 500;">Enterprise Threat Intelligence Platform</div>
    </div>
    """,
    unsafe_allow_html=True
)

st.sidebar.markdown("---")

selected_page = st.sidebar.radio(
    "NAVIGATION MODULES",
    ["SOC Overview", "New Target Scan"],
    index=0
)

st.sidebar.markdown("---")
st.sidebar.caption("Commercial SOC Triage & Threat Intelligence System v2.0")

# Page Routing
if selected_page == "SOC Overview":
    soc_overview.render(conn)
elif selected_page == "New Target Scan":
    new_scan.render(conn)
