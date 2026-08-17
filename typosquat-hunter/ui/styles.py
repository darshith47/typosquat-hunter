"""
Enterprise SOC Design System & CSS Rules
=========================================
Custom dark theme stylesheet for the Typosquat Domain Hunter Threat Intelligence Platform.

Palette:
  - Background: #0B1220
  - Cards: #141E30
  - Borders: #243447
  - Primary Accent: #4F8EF7
  - Danger / Critical: #EF4444
  - Warning / High: #F59E0B
  - Success / Low: #22C55E
  - Text: #E5E7EB
  - Muted: #94A3B8
"""

GLOBAL_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

/* ==========================================================================
   Base DOM Overrides & Hide Default Streamlit Chrome
   ========================================================================== */
html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;
    background-color: #0B1220 !important;
    color: #E5E7EB !important;
}

.stApp {
    background-color: #0B1220 !important;
}

#MainMenu, header, footer {
    visibility: hidden !important;
    height: 0px !important;
}

.block-container {
    padding-top: 1.5rem !important;
    padding-bottom: 2rem !important;
    max-width: 1550px !important;
}

/* Sidebar Customization */
[data-testid="stSidebar"] {
    background-color: #0B1220 !important;
    border-right: 1px solid #243447 !important;
}

[data-testid="stSidebarContent"] {
    background-color: #0B1220 !important;
}

/* ==========================================================================
   Typography & Gradient Headers
   ========================================================================== */
h1, h2, h3, h4, h5, h6 {
    color: #E5E7EB !important;
    font-weight: 700 !important;
}

.soc-gradient-header {
    background: linear-gradient(135deg, #4F8EF7 0%, #3B82F6 50%, #93C5FD 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    font-size: 2rem !important;
    font-weight: 800 !important;
    letter-spacing: -0.5px;
    margin-bottom: 0.2rem;
}

.soc-subtext {
    color: #94A3B8;
    font-size: 0.92rem;
    margin-bottom: 1.5rem;
}

/* ==========================================================================
   Enterprise Glassmorphic Metric Cards
   ========================================================================== */
.soc-metric-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 1rem;
    margin-bottom: 1.5rem;
}

.soc-metric-card {
    background: #141E30;
    border: 1px solid #243447;
    border-radius: 10px;
    padding: 1.1rem 1.2rem;
    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.25);
    transition: transform 0.2s ease, border-color 0.2s ease;
}

.soc-metric-card:hover {
    transform: translateY(-2px);
    border-color: #4F8EF7;
}

.soc-metric-title {
    font-size: 0.78rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: #94A3B8;
    margin-bottom: 0.4rem;
}

.soc-metric-value {
    font-size: 1.8rem;
    font-weight: 800;
    color: #E5E7EB;
    font-family: 'JetBrains Mono', monospace;
}

.soc-metric-value.critical { color: #EF4444; }
.soc-metric-value.high { color: #F59E0B; }
.soc-metric-value.success { color: #22C55E; }
.soc-metric-value.primary { color: #4F8EF7; }

/* ==========================================================================
   Badges, Status Pills & Micro Components
   ========================================================================== */
.badge {
    display: inline-flex;
    align-items: center;
    padding: 0.25rem 0.6rem;
    border-radius: 6px;
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.badge-critical { background: rgba(239, 68, 68, 0.15); color: #EF4444; border: 1px solid rgba(239, 68, 68, 0.3); }
.badge-high { background: rgba(245, 158, 11, 0.15); color: #F59E0B; border: 1px solid rgba(245, 158, 11, 0.3); }
.badge-medium { background: rgba(59, 130, 246, 0.15); color: #60A5FA; border: 1px solid rgba(59, 130, 246, 0.3); }
.badge-low { background: rgba(34, 197, 94, 0.15); color: #22C55E; border: 1px solid rgba(34, 197, 94, 0.3); }
.badge-p1 { background: #EF4444; color: #FFFFFF; font-weight: 800; }
.badge-p2 { background: #F59E0B; color: #111827; font-weight: 800; }
.badge-p3 { background: #3B82F6; color: #FFFFFF; }
.badge-p4 { background: #334155; color: #94A3B8; }

/* ==========================================================================
   Containers & Tables
   ========================================================================== */
.soc-card {
    background: #141E30;
    border: 1px solid #243447;
    border-radius: 12px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
}

.stDataFrame {
    background: #141E30 !important;
    border: 1px solid #243447 !important;
    border-radius: 8px !important;
}

/* Custom Scrollbars */
::-webkit-scrollbar {
    width: 8px;
    height: 8px;
}
::-webkit-scrollbar-track {
    background: #0B1220;
}
::-webkit-scrollbar-thumb {
    background: #243447;
    border-radius: 4px;
}
::-webkit-scrollbar-thumb:hover {
    background: #4F8EF7;
}

</style>
"""
