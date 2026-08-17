"""
Database Schema
================
SQLite schema for the Enterprise Typosquat Domain Hunter & Threat Intelligence Platform.

Safe initialization strategy: CREATE TABLE IF NOT EXISTS.
Schema versioning via a schema_version table for future migrations.

CURRENT_VERSION: 2
"""

from __future__ import annotations

CURRENT_VERSION = 2

# ---------------------------------------------------------------------------
# DDL Statements
# ---------------------------------------------------------------------------

DDL_STATEMENTS = [

    # Schema version tracking
    """
    CREATE TABLE IF NOT EXISTS schema_version (
        id          INTEGER PRIMARY KEY,
        version     INTEGER NOT NULL,
        applied_at  TEXT    NOT NULL
    )
    """,

    # Monitored targets (Watchlist)
    """
    CREATE TABLE IF NOT EXISTS targets (
        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
        domain              TEXT    NOT NULL UNIQUE,
        display_name        TEXT,
        created_at          TEXT    NOT NULL,
        last_scanned        TEXT,
        last_exposure_score INTEGER
    )
    """,

    # Scan runs
    """
    CREATE TABLE IF NOT EXISTS scans (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id       INTEGER NOT NULL REFERENCES targets(id),
        started_at      TEXT    NOT NULL,
        completed_at    TEXT,
        duration_seconds REAL,
        candidate_count INTEGER DEFAULT 0,
        resolving_count INTEGER DEFAULT 0,
        high_risk_count INTEGER DEFAULT 0,
        critical_count  INTEGER DEFAULT 0,
        p1_count        INTEGER DEFAULT 0,
        exposure_score  INTEGER,
        is_demo         INTEGER DEFAULT 0
    )
    """,

    # Persistent candidate identity (one record per candidate domain per target)
    """
    CREATE TABLE IF NOT EXISTS candidates (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id     INTEGER NOT NULL REFERENCES targets(id),
        domain        TEXT    NOT NULL,
        mutation_type TEXT    NOT NULL DEFAULT 'other',
        first_seen    TEXT    NOT NULL,
        last_seen     TEXT    NOT NULL,
        is_demo       INTEGER DEFAULT 0,
        UNIQUE(target_id, domain)
    )
    """,

    # Per-scan observations for a candidate
    """
    CREATE TABLE IF NOT EXISTS observations (
        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id        INTEGER NOT NULL REFERENCES candidates(id),
        scan_id             INTEGER NOT NULL REFERENCES scans(id),
        observed_at         TEXT    NOT NULL,
        dns_resolves        INTEGER DEFAULT 0,
        ip_addresses        TEXT    DEFAULT '',
        mx_configured       INTEGER DEFAULT 0,
        mx_records          TEXT    DEFAULT '',
        has_tls             INTEGER DEFAULT 0,
        tls_issuer          TEXT,
        tls_not_after       TEXT,
        nameservers         TEXT    DEFAULT '',
        rdap_available      INTEGER DEFAULT 0,
        registration_date   TEXT,
        registrant_org      TEXT,
        registrar           TEXT,
        similarity_score    INTEGER,
        similarity_reasons  TEXT,
        mutation_type       TEXT,
        risk_score          INTEGER,
        risk_level          TEXT,
        risk_factors_json   TEXT,
        confidence_level    TEXT,
        evidence_coverage_json TEXT,
        priority            TEXT,
        priority_rationale  TEXT,
        recommended_action  TEXT
    )
    """,

    # Investigation status
    """
    CREATE TABLE IF NOT EXISTS investigation_status (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER NOT NULL UNIQUE REFERENCES candidates(id),
        status       TEXT    NOT NULL DEFAULT 'New',
        changed_at   TEXT    NOT NULL
    )
    """,

    # Analyst notes
    """
    CREATE TABLE IF NOT EXISTS analyst_notes (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER NOT NULL REFERENCES candidates(id),
        note_text    TEXT    NOT NULL,
        created_at   TEXT    NOT NULL,
        updated_at   TEXT    NOT NULL
    )
    """,

    # DNS record snapshots
    """
    CREATE TABLE IF NOT EXISTS dns_records (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id INTEGER NOT NULL REFERENCES observations(id),
        record_type    TEXT    NOT NULL,
        value          TEXT    NOT NULL,
        observed_at    TEXT    NOT NULL
    )
    """,

    # RDAP / WHOIS results
    """
    CREATE TABLE IF NOT EXISTS rdap_results (
        id                INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id    INTEGER NOT NULL REFERENCES observations(id),
        registrar         TEXT,
        registration_date TEXT,
        expiry_date       TEXT,
        registrant_org    TEXT,
        nameservers       TEXT,
        raw_json          TEXT,
        queried_at        TEXT    NOT NULL
    )
    """,

    # TLS results
    """
    CREATE TABLE IF NOT EXISTS tls_results (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id INTEGER NOT NULL REFERENCES observations(id),
        issuer         TEXT,
        subject        TEXT,
        not_before     TEXT,
        not_after      TEXT,
        san_domains    TEXT,
        serial_number  TEXT,
        cipher_suite   TEXT,
        protocol       TEXT,
        is_self_signed INTEGER DEFAULT 0,
        queried_at     TEXT    NOT NULL
    )
    """,

    # Infrastructure details
    """
    CREATE TABLE IF NOT EXISTS infrastructure_details (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id  INTEGER NOT NULL REFERENCES observations(id),
        asn              TEXT,
        hosting_provider TEXT,
        country          TEXT,
        country_code     TEXT,
        cloud_provider   TEXT,
        is_shared_hosting INTEGER DEFAULT 0,
        open_ports       TEXT,
        technologies     TEXT,
        cdn_waf          TEXT,
        queried_at       TEXT    NOT NULL
    )
    """,

    # Threat Intelligence Results
    """
    CREATE TABLE IF NOT EXISTS threat_intel_results (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id INTEGER NOT NULL REFERENCES observations(id),
        provider_name   TEXT    NOT NULL,
        verdict         TEXT    NOT NULL DEFAULT 'Clean',
        malicious_count INTEGER DEFAULT 0,
        total_scans     INTEGER DEFAULT 0,
        details_json    TEXT,
        queried_at      TEXT    NOT NULL
    )
    """,

    # IOC Table
    """
    CREATE TABLE IF NOT EXISTS iocs (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER NOT NULL REFERENCES candidates(id),
        ioc_type     TEXT    NOT NULL,
        value        TEXT    NOT NULL,
        threat_type  TEXT    DEFAULT 'Typosquatting',
        first_seen   TEXT    NOT NULL,
        last_seen    TEXT    NOT NULL
    )
    """,

    # MITRE ATT&CK Mappings
    """
    CREATE TABLE IF NOT EXISTS mitre_mappings (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id INTEGER NOT NULL REFERENCES observations(id),
        technique_id   TEXT    NOT NULL,
        technique_name TEXT    NOT NULL,
        tactic         TEXT    NOT NULL,
        description    TEXT
    )
    """,

    # Evidence & activity timeline
    """
    CREATE TABLE IF NOT EXISTS timeline_events (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id INTEGER NOT NULL REFERENCES candidates(id),
        scan_id      INTEGER REFERENCES scans(id),
        event_type   TEXT    NOT NULL,
        severity     TEXT    DEFAULT 'Informational',
        description  TEXT    NOT NULL,
        occurred_at  TEXT    NOT NULL
    )
    """,

    # Change detection records
    """
    CREATE TABLE IF NOT EXISTS changes (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id    INTEGER NOT NULL REFERENCES candidates(id),
        scan_id         INTEGER REFERENCES scans(id),
        change_type     TEXT    NOT NULL,
        severity        TEXT    NOT NULL DEFAULT 'Informational',
        previous_value  TEXT,
        current_value   TEXT,
        detected_at     TEXT    NOT NULL,
        description     TEXT    NOT NULL
    )
    """,

    # Reputation results (legacy & provider compatibility)
    """
    CREATE TABLE IF NOT EXISTS reputation_results (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id   INTEGER NOT NULL REFERENCES candidates(id),
        scan_id        INTEGER REFERENCES scans(id),
        provider_name  TEXT    NOT NULL,
        result_json    TEXT,
        result_summary TEXT,
        queried_at     TEXT    NOT NULL
    )
    """,
]

# ---------------------------------------------------------------------------
# Index creation
# ---------------------------------------------------------------------------

INDEX_STATEMENTS = [
    "CREATE INDEX IF NOT EXISTS idx_candidates_target ON candidates(target_id)",
    "CREATE INDEX IF NOT EXISTS idx_candidates_domain ON candidates(domain)",
    "CREATE INDEX IF NOT EXISTS idx_observations_candidate ON observations(candidate_id)",
    "CREATE INDEX IF NOT EXISTS idx_observations_scan ON observations(scan_id)",
    "CREATE INDEX IF NOT EXISTS idx_changes_candidate ON changes(candidate_id)",
    "CREATE INDEX IF NOT EXISTS idx_timeline_candidate ON timeline_events(candidate_id)",
    "CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_id)",
    "CREATE INDEX IF NOT EXISTS idx_iocs_candidate ON iocs(candidate_id)",
    "CREATE INDEX IF NOT EXISTS idx_infra_observation ON infrastructure_details(observation_id)",
    "CREATE INDEX IF NOT EXISTS idx_intel_observation ON threat_intel_results(observation_id)",
    "CREATE INDEX IF NOT EXISTS idx_mitre_observation ON mitre_mappings(observation_id)",
]
