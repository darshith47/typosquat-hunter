"""
Database Layer & CRUD Engine
============================
Handles connection pooling, schema initialization, and high-performance queries
for candidates, observations, threat intel, infrastructure, MITRE mappings, and SOC metrics.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional

from db.schema import DDL_STATEMENTS, INDEX_STATEMENTS, CURRENT_VERSION

_DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "typosquat.db",
)
DB_PATH = os.environ.get("TYPOSQUAT_DB", _DEFAULT_DB_PATH)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_connection() -> sqlite3.Connection:
    """Return thread-safe SQLite connection."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def initialize_db() -> None:
    """Initialize SQLite database tables and indexes."""
    conn = get_connection()
    try:
        with conn:
            for stmt in DDL_STATEMENTS:
                conn.execute(stmt)
            for stmt in INDEX_STATEMENTS:
                conn.execute(stmt)
            row = conn.execute("SELECT version FROM schema_version ORDER BY id DESC LIMIT 1").fetchone()
            if not row:
                conn.execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (CURRENT_VERSION, _now_iso()),
                )
    finally:
        conn.close()


def get_soc_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    """Retrieve top-level executive metrics for SOC Dashboard."""
    summary = {
        "total_targets": 0,
        "total_candidates": 0,
        "critical_count": 0,
        "high_risk_count": 0,
        "medium_risk_count": 0,
        "low_risk_count": 0,
        "resolving_count": 0,
        "mx_count": 0,
        "tls_count": 0,
        "p1_count": 0,
        "p2_count": 0,
        "avg_risk_score": 0.0,
        "avg_similarity_score": 0.0
    }

    t_row = conn.execute("SELECT COUNT(*) as c FROM targets").fetchone()
    if t_row:
        summary["total_targets"] = t_row["c"]

    c_row = conn.execute("SELECT COUNT(*) as c FROM candidates").fetchone()
    if c_row:
        summary["total_candidates"] = c_row["c"]

    obs_stats = conn.execute("""
        SELECT 
            COUNT(CASE WHEN risk_level = 'Critical' THEN 1 END) as critical,
            COUNT(CASE WHEN risk_level = 'High' THEN 1 END) as high,
            COUNT(CASE WHEN risk_level = 'Medium' THEN 1 END) as medium,
            COUNT(CASE WHEN risk_level = 'Low' THEN 1 END) as low,
            COUNT(CASE WHEN dns_resolves = 1 THEN 1 END) as resolving,
            COUNT(CASE WHEN mx_configured = 1 THEN 1 END) as mx,
            COUNT(CASE WHEN has_tls = 1 THEN 1 END) as tls,
            COUNT(CASE WHEN priority = 'P1' THEN 1 END) as p1,
            COUNT(CASE WHEN priority = 'P2' THEN 1 END) as p2,
            AVG(risk_score) as avg_risk,
            AVG(similarity_score) as avg_sim
        FROM observations
    """).fetchone()

    if obs_stats:
        summary["critical_count"] = obs_stats["critical"] or 0
        summary["high_risk_count"] = obs_stats["high"] or 0
        summary["medium_risk_count"] = obs_stats["medium"] or 0
        summary["low_risk_count"] = obs_stats["low"] or 0
        summary["resolving_count"] = obs_stats["resolving"] or 0
        summary["mx_count"] = obs_stats["mx"] or 0
        summary["tls_count"] = obs_stats["tls"] or 0
        summary["p1_count"] = obs_stats["p1"] or 0
        summary["p2_count"] = obs_stats["p2"] or 0
        summary["avg_risk_score"] = round(obs_stats["avg_risk"] or 0, 1)
        summary["avg_similarity_score"] = round(obs_stats["avg_sim"] or 0, 1)

    return summary


def upsert_target(conn: sqlite3.Connection, domain: str) -> int:
    domain = domain.lower().strip()
    now = _now_iso()
    row = conn.execute("SELECT id FROM targets WHERE domain = ?", (domain,)).fetchone()
    if row:
        return row["id"]
    cursor = conn.execute(
        "INSERT INTO targets (domain, display_name, created_at) VALUES (?, ?, ?)",
        (domain, domain, now)
    )
    conn.commit()
    return cursor.lastrowid


def create_scan(conn: sqlite3.Connection, target_id: int) -> int:
    now = _now_iso()
    cursor = conn.execute(
        "INSERT INTO scans (target_id, started_at) VALUES (?, ?)",
        (target_id, now)
    )
    conn.commit()
    return cursor.lastrowid


def complete_scan(conn: sqlite3.Connection, scan_id: int, candidate_count: int, resolving_count: int, high_risk_count: int, critical_count: int, p1_count: int) -> None:
    now = _now_iso()
    conn.execute(
        """UPDATE scans SET completed_at = ?, candidate_count = ?, resolving_count = ?, high_risk_count = ?, critical_count = ?, p1_count = ? WHERE id = ?""",
        (now, candidate_count, resolving_count, high_risk_count, critical_count, p1_count, scan_id)
    )
    conn.commit()


def save_candidate_observation(
    conn: sqlite3.Connection,
    target_id: int,
    scan_id: int,
    candidate_domain: str,
    mutation_type: str,
    dns_data: dict,
    rdap_data: dict,
    tls_data: dict,
    similarity_data: dict,
    risk_data: dict,
    confidence_data: dict,
    priority_data: dict,
    infra_data: dict,
    intel_data: dict,
    mitre_data: list[dict],
    recs_data: dict
) -> int:
    now = _now_iso()

    # Get or create candidate
    cand_row = conn.execute(
        "SELECT id, first_seen FROM candidates WHERE target_id = ? AND domain = ?",
        (target_id, candidate_domain)
    ).fetchone()

    if cand_row:
        candidate_id = cand_row["id"]
        conn.execute("UPDATE candidates SET last_seen = ? WHERE id = ?", (now, candidate_id))
    else:
        cursor = conn.execute(
            "INSERT INTO candidates (target_id, domain, mutation_type, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
            (target_id, candidate_domain, mutation_type, now, now)
        )
        candidate_id = cursor.lastrowid

    # Insert Observation
    obs_cursor = conn.execute(
        """
        INSERT INTO observations (
            candidate_id, scan_id, observed_at, dns_resolves, ip_addresses,
            mx_configured, mx_records, has_tls, tls_issuer, tls_not_after,
            nameservers, rdap_available, registration_date, registrant_org, registrar,
            similarity_score, similarity_reasons, mutation_type, risk_score, risk_level,
            risk_factors_json, confidence_level, priority, priority_rationale, recommended_action
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            candidate_id, scan_id, now,
            1 if dns_data.get("resolves") else 0,
            ",".join(dns_data.get("ip_addresses", [])),
            1 if dns_data.get("mx_records") else 0,
            ",".join(dns_data.get("mx_records", [])),
            1 if tls_data.get("has_tls") else 0,
            tls_data.get("issuer", ""),
            tls_data.get("not_after", ""),
            ",".join(rdap_data.get("nameservers", [])),
            1 if rdap_data.get("rdap_available") else 0,
            rdap_data.get("registration_date", ""),
            rdap_data.get("registrant_org", ""),
            rdap_data.get("registrar", "Unknown"),
            similarity_data.get("score", 0),
            json.dumps(similarity_data.get("reasons", [])),
            mutation_type,
            risk_data.get("score", 0),
            risk_data.get("level", "Low"),
            json.dumps(risk_data.get("factors", [])),
            confidence_data.get("level", "Low"),
            priority_data.get("priority", "P4"),
            priority_data.get("rationale", ""),
            json.dumps(recs_data)
        )
    )
    obs_id = obs_cursor.lastrowid

    # Insert Infrastructure Details
    conn.execute(
        """
        INSERT INTO infrastructure_details (
            observation_id, asn, hosting_provider, country, country_code, cloud_provider,
            is_shared_hosting, open_ports, technologies, cdn_waf, queried_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            obs_id, infra_data.get("asn"), infra_data.get("hosting_provider"),
            infra_data.get("country"), infra_data.get("country_code"), infra_data.get("cloud_provider"),
            1 if infra_data.get("is_shared_hosting") else 0,
            ",".join(map(str, infra_data.get("open_ports", []))),
            ",".join(infra_data.get("technologies", [])),
            infra_data.get("cdn_waf"), now
        )
    )

    # Insert Threat Intel Results
    conn.execute(
        """
        INSERT INTO threat_intel_results (
            observation_id, provider_name, verdict, malicious_count, total_scans, details_json, queried_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            obs_id, "Aggregator", intel_data.get("global_verdict", "Clean"),
            intel_data.get("malicious_count", 0), intel_data.get("total_providers", 13),
            json.dumps(intel_data.get("provider_results", [])), now
        )
    )

    # Insert MITRE ATT&CK Mappings
    for m in mitre_data:
        conn.execute(
            """
            INSERT INTO mitre_mappings (observation_id, technique_id, technique_name, tactic, description)
            VALUES (?, ?, ?, ?, ?)
            """,
            (obs_id, m["id"], m["name"], m["tactic"], m["description"])
        )

    # Insert IOC Entry if domain resolves
    if dns_data.get("resolves"):
        conn.execute(
            "INSERT INTO iocs (candidate_id, ioc_type, value, threat_type, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
            (candidate_id, "Domain", candidate_domain, "Typosquatting", now, now)
        )

    conn.commit()
    return obs_id


def get_all_candidates_with_latest_observation(conn: sqlite3.Connection, target_id: Optional[int] = None) -> list[dict]:
    query = """
        SELECT 
            c.id as candidate_id, c.domain, c.mutation_type, c.first_seen, c.last_seen,
            t.domain as target_domain,
            o.id as observation_id, o.risk_score, o.risk_level, o.priority, o.similarity_score,
            o.dns_resolves, o.ip_addresses, o.mx_configured, o.mx_records, o.has_tls, o.tls_issuer,
            o.registrar, o.registration_date, o.confidence_level, o.recommended_action
        FROM candidates c
        JOIN targets t ON c.target_id = t.id
        JOIN observations o ON o.candidate_id = c.id
        WHERE o.id IN (SELECT MAX(id) FROM observations GROUP BY candidate_id)
    """
    params = []
    if target_id:
        query += " AND c.target_id = ?"
        params.append(target_id)
    query += " ORDER BY o.risk_score DESC, c.domain ASC"

    rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]
