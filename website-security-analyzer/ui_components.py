"""
ui_components.py - Enterprise UI/UX Design System and Reusable Components.
Provides dark-slate corporate theme styling, metric cards, status badges, and layout helpers.
Defensive Website Security Assessment Platform.
"""

import streamlit as st
from typing import Dict, Any

# Enterprise Color Palette
PRIMARY_BLUE = "#0284C7"
SUCCESS_EMERALD = "#10B981"
WARNING_AMBER = "#F59E0B"
DANGER_CRIMSON = "#EF4444"
INFO_SLATE = "#64748B"
BG_SLATE_DARK = "#0F172A"
CONTAINER_SLATE = "#1E293B"
BORDER_SLATE = "#334155"
TEXT_LIGHT = "#F8FAFC"
TEXT_MUTED = "#94A3B8"

ENTERPRISE_CSS = """
<style>
    /* Base Slate Dark Theme */
    .stApp {
        background-color: #0F172A;
        color: #F8FAFC;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }
    
    /* Sidebar Styling */
    section[data-testid="stSidebar"] {
        background-color: #1E293B !important;
        border-right: 1px solid #334155 !important;
    }

    /* Enterprise Main Header Banner */
    .enterprise-header {
        background: linear-gradient(135deg, #1E293B 0%, #0F172A 100%);
        border: 1px solid #334155;
        border-radius: 8px;
        padding: 24px;
        margin-bottom: 24px;
        box-shadow: 0 4px 12px rgba(0,0,0,0.4);
    }
    .enterprise-title {
        color: #0284C7;
        font-size: 2.0rem;
        font-weight: 700;
        letter-spacing: -0.5px;
        margin: 0;
    }
    .enterprise-subtitle {
        color: #94A3B8;
        font-size: 0.95rem;
        margin-top: 6px;
    }

    /* Enterprise Metric Card */
    .enterprise-card {
        background-color: #1E293B;
        border: 1px solid #334155;
        border-radius: 8px;
        padding: 18px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.2);
    }
    .enterprise-card-title {
        font-size: 0.80rem;
        font-weight: 600;
        color: #94A3B8;
        text-transform: uppercase;
        letter-spacing: 0.8px;
    }
    .enterprise-card-value {
        font-size: 1.9rem;
        font-weight: 700;
        margin-top: 6px;
    }
    .enterprise-card-sub {
        font-size: 0.82rem;
        color: #64748B;
        margin-top: 4px;
    }

    /* Score & Letter Grade Card */
    .grade-container {
        background-color: #1E293B;
        border: 1px solid #334155;
        border-radius: 8px;
        padding: 20px;
        text-align: center;
    }
    .grade-display {
        font-size: 3.5rem;
        font-weight: 900;
        line-height: 1;
    }
    .grade-score {
        font-size: 1.4rem;
        font-weight: 700;
        margin-top: 6px;
    }

    /* Status Badges */
    .badge {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 4px;
        font-size: 0.78rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    .badge-critical {
        background-color: rgba(239, 68, 68, 0.15);
        color: #EF4444;
        border: 1px solid #EF4444;
    }
    .badge-high {
        background-color: rgba(245, 158, 11, 0.15);
        color: #F59E0B;
        border: 1px solid #F59E0B;
    }
    .badge-medium {
        background-color: rgba(2, 132, 199, 0.15);
        color: #0284C7;
        border: 1px solid #0284C7;
    }
    .badge-low {
        background-color: rgba(16, 185, 129, 0.15);
        color: #10B981;
        border: 1px solid #10B981;
    }
    .badge-info {
        background-color: rgba(100, 116, 139, 0.15);
        color: #94A3B8;
        border: 1px solid #64748B;
    }

    /* Clean Enterprise Tables */
    .stDataFrame {
        border: 1px solid #334155 !important;
        border-radius: 6px;
    }
</style>
"""


def inject_enterprise_styles():
    """Injects CSS into Streamlit page."""
    st.markdown(ENTERPRISE_CSS, unsafe_allow_html=True)


def render_banner(title: str, subtitle: str):
    """Renders enterprise top banner."""
    st.markdown(f"""
    <div class="enterprise-header">
        <div class="enterprise-title">{title}</div>
        <div class="enterprise-subtitle">{subtitle}</div>
    </div>
    """, unsafe_allow_html=True)


def render_metric_widget(title: str, value: str, subtext: str = "", color: str = "#0284C7"):
    """Renders a single enterprise metric card."""
    st.markdown(f"""
    <div class="enterprise-card">
        <div class="enterprise-card-title">{title}</div>
        <div class="enterprise-card-value" style="color: {color};">{value}</div>
        <div class="enterprise-card-sub">{subtext}</div>
    </div>
    """, unsafe_allow_html=True)


def get_badge_html(text: str, severity: str = "info") -> str:
    """Generates HTML string for severity status badge."""
    sev_lower = severity.lower()
    if "crit" in sev_lower or "f" == sev_lower or "poor" in sev_lower:
        cls = "badge-critical"
    elif "high" in sev_lower or "d" == sev_lower:
        cls = "badge-high"
    elif "med" in sev_lower or "c" == sev_lower:
        cls = "badge-medium"
    elif "low" in sev_lower or "pass" in sev_lower or "a" in sev_lower or "b" in sev_lower:
        cls = "badge-low"
    else:
        cls = "badge-info"

    return f'<span class="badge {cls}">{text}</span>'
