"""
Multi-Format Report Generator Engine
====================================
Generates commercial reports in CSV, JSON (STIX-compatible), and PDF formats.
Supports:
  - Executive Summary Report (PDF)
  - Technical SOC Report (PDF)
  - IOC Summary Report (PDF/CSV/JSON)
"""

from __future__ import annotations

import csv
import json
import io
from datetime import datetime, timezone
from typing import List, Dict, Any

try:
    from fpdf import FPDF
    _FPDF_AVAILABLE = True
except ImportError:
    _FPDF_AVAILABLE = False


def generate_csv_report(candidates: list[dict]) -> str:
    """Generate CSV string for candidate domains."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Domain", "Target Domain", "Mutation Type", "Risk Level", "Risk Score",
        "Priority", "Resolves", "IP Addresses", "MX Configured", "TLS Active",
        "Registrar", "First Seen", "Last Seen"
    ])

    for c in candidates:
        writer.writerow([
            c.get("domain", ""),
            c.get("target_domain", ""),
            c.get("mutation_type", ""),
            c.get("risk_level", ""),
            c.get("risk_score", 0),
            c.get("priority", ""),
            "Yes" if c.get("dns_resolves") else "No",
            c.get("ip_addresses", ""),
            "Yes" if c.get("mx_configured") else "No",
            "Yes" if c.get("has_tls") else "No",
            c.get("registrar", ""),
            c.get("first_seen", ""),
            c.get("last_seen", "")
        ])

    return output.getvalue()


def generate_stix_json(candidates: list[dict], target_domain: str) -> str:
    """Generate STIX 2.1 compliant JSON format for Threat Intelligence sharing."""
    stix_bundle = {
        "type": "bundle",
        "id": f"bundle--typosquat-hunter-{int(datetime.now().timestamp())}",
        "spec_version": "2.1",
        "objects": []
    }

    for c in candidates:
        domain = c.get("domain", "")
        if not domain:
            continue
        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{domain.replace('.', '-')}",
            "created": datetime.now(timezone.utc).isoformat(),
            "name": f"Lookalike Typosquat Domain: {domain}",
            "description": f"Targeting {target_domain}. Risk Level: {c.get('risk_level', 'Low')}",
            "pattern": f"[domain-name:value = '{domain}']",
            "pattern_type": "stix",
            "valid_from": datetime.now(timezone.utc).isoformat()
        }
        stix_bundle["objects"].append(indicator)

    return json.dumps(stix_bundle, indent=2)


def generate_pdf_report(target_domain: str, candidates: list[dict], summary_metrics: dict) -> bytes:
    """Generate PDF Executive Report."""
    if not _FPDF_AVAILABLE:
        # Fallback simple text buffer if FPDF is not installed
        buf = io.BytesIO()
        buf.write(f"Typosquat Hunter Executive Report - Target: {target_domain}\n".encode("utf-8"))
        buf.write(f"Total Candidates: {len(candidates)}\n".encode("utf-8"))
        return buf.getvalue()

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(15, 23, 42) # Slate Dark

    # Title
    pdf.cell(0, 10, "Typosquat Hunter Threat Intelligence Report", ln=True, align="C")
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(0, 8, f"Target Domain: {target_domain} | Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}", ln=True, align="C")
    pdf.ln(10)

    # Executive Summary Metrics
    pdf.set_font("Helvetica", "B", 14)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, "Executive Summary Metrics", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(51, 65, 85)

    metrics_text = (
        f"Total Candidates Evaluated: {summary_metrics.get('total_candidates', len(candidates))}  |  "
        f"Critical Risk: {summary_metrics.get('critical_count', 0)}  |  "
        f"High Risk: {summary_metrics.get('high_risk_count', 0)}  |  "
        f"Resolving Infrastructure: {summary_metrics.get('resolving_count', 0)}"
    )
    pdf.multi_cell(0, 6, metrics_text)
    pdf.ln(8)

    # Top Dangerous Candidates Table
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Top Priority Threat Candidates", ln=True)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(30, 41, 59)
    pdf.set_text_color(255, 255, 255)

    col_widths = [55, 30, 25, 25, 55]
    pdf.cell(col_widths[0], 7, "Candidate Domain", border=1, fill=True)
    pdf.cell(col_widths[1], 7, "Mutation", border=1, fill=True)
    pdf.cell(col_widths[2], 7, "Risk Level", border=1, fill=True)
    pdf.cell(col_widths[3], 7, "Priority", border=1, fill=True)
    pdf.cell(col_widths[4], 7, "Resolving IP / Registrar", border=1, fill=True, ln=True)

    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(30, 41, 59)

    for c in candidates[:20]: # Top 20 items
        pdf.cell(col_widths[0], 6, str(c.get("domain", ""))[:28], border=1)
        pdf.cell(col_widths[1], 6, str(c.get("mutation_type", ""))[:14], border=1)
        pdf.cell(col_widths[2], 6, str(c.get("risk_level", "")), border=1)
        pdf.cell(col_widths[3], 6, str(c.get("priority", "")), border=1)
        ip_reg = str(c.get("ip_addresses", "") or c.get("registrar", ""))[:28]
        pdf.cell(col_widths[4], 6, ip_reg, border=1, ln=True)

    buf = io.BytesIO()
    pdf_output = pdf.output(dest="S")
    if isinstance(pdf_output, str):
        buf.write(pdf_output.encode("latin1"))
    else:
        buf.write(pdf_output)
    return buf.getvalue()
