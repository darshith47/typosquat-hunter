<div align="center">

# 🔍 Typosquat Hunter

### Domain Impersonation Detection & Brand Protection Intelligence Platform

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/Version-1.0.0-6366F1?style=flat-square)](https://github.com)
[![Security](https://img.shields.io/badge/Purpose-Defensive-EF4444?style=flat-square&logo=shield&logoColor=white)](https://github.com)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)](https://streamlit.io)
[![Contributions](https://img.shields.io/badge/Contributions-Welcome-F59E0B?style=flat-square)](CONTRIBUTING.md)
[![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://sqlite.org)

<br/>

> **Detect lookalike domains. Identify brand impersonation. Prioritise analyst investigations.**  
> A SOC-grade threat intelligence platform for defensive domain monitoring.

<br/>

```
┌─────────────────────────────────────────────────────────────────┐
│                                                                 │
│    TARGET DOMAIN        PERMUTATIONS          RISK ENGINE       │
│                                                                 │
│   paypal.com    ──▶   paypa1.com      ──▶   Risk:  86/100      │
│                        pay-pal.com           Sim:   94/100      │
│                        paypaI.com            Conf:  High        │
│                        paipal.com            Prio:  P1          │
│                        paypal.net            Status: New        │
│                                                                 │
│              Brand Exposure Score: 72/100 — HIGH               │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

</div>

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Architecture](#architecture)
- [Screenshots](#screenshots)
- [Installation](#installation)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [Detection Techniques](#detection-techniques)
- [Scoring System](#scoring-system)
- [Security Use Cases](#security-use-cases)
- [Output Examples](#output-examples)
- [Performance](#performance)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Methodology](#methodology)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Overview

### What is Typosquatting?

Typosquatting is a form of cybercrime where threat actors register domain names that closely resemble legitimate brands or organisations — exploiting common typographical errors, visual character confusion, and URL fatigue to deceive users.

```
Legitimate:   paypal.com
Lookalikes:   paypa1.com   (digit substitution)
              pay-pal.com  (hyphen insertion)
              paypaI.com   (capital I replacing l)
              paaypal.com  (character duplication)
              paypal.net   (TLD variation)
```

### Why It Matters

| Attack Vector | Real-World Impact |
|---|---|
| **Credential Phishing** | Fake login pages on lookalike domains harvest user credentials |
| **Email Spoofing** | Attackers configure MX records to send convincing phishing emails |
| **Brand Impersonation** | Customer trust eroded by fraudulent sites mimicking legitimate services |
| **Malware Distribution** | Drive-by downloads served from visually identical domains |
| **Business Email Compromise** | Finance teams redirected to attacker-controlled payment portals |

According to industry reports, thousands of typosquat domains are registered daily targeting major brands. Security teams without automated monitoring often discover these threats only after incidents have occurred.

### How Typosquat Hunter Helps

Typosquat Hunter is a **defensive intelligence platform** that gives security analysts an automated, explainable view of the lookalike domain landscape surrounding any monitored target. It moves beyond simple domain generation to deliver a full analyst workflow:

1. **Generate** — Systematically create permutations using 9 distinct mutation techniques
2. **Enrich** — Query DNS, RDAP registration data, and TLS certificates for each candidate
3. **Score** — Produce five separate analytical metrics (not a single opaque score)
4. **Triage** — Assign P1–P4 analyst priority with documented rationale
5. **Track** — Persist observations over time; detect infrastructure changes automatically
6. **Export** — Produce investigation-ready IOC exports in CSV and JSON

---

## Key Features

### 🔬 Permutation Engine

- **9 mutation techniques**: character deletion, insertion, substitution, transposition, duplication, keyboard-neighbor, homoglyph, TLD variation, hyphenation, and word additions
- Generates up to 500 deduplicated candidates per target
- Configurable technique selection and candidate limits

### 📊 Five-Metric Scoring System

Unlike tools that reduce all analysis to a single score, Typosquat Hunter maintains five analytically distinct outputs:

| Metric | Question | Range |
|---|---|---|
| **Similarity Score** | How closely does this resemble the target? | 0–100 |
| **Risk Score** | How concerning are the observed indicators? | 0–100 |
| **Confidence Level** | How complete is the evidence? | Low / Medium / High |
| **Analyst Priority** | How urgently should this be investigated? | P1 / P2 / P3 / P4 |
| **Brand Exposure Score** | How significant is the overall exposure landscape? | 0–100 |

### 🌐 DNS Intelligence

- A / AAAA record resolution
- MX record detection (email infrastructure monitoring)
- Nameserver enumeration
- Change detection across scans

### 📋 RDAP Registration Analysis

- Registration date and age calculation
- Registrar identification
- Expiry date tracking
- Structured RDAP protocol queries

### 🔒 TLS Certificate Analysis

- Certificate issuer and subject extraction
- Validity period inspection
- Subject Alternative Name (SAN) analysis
- Certificate change detection

### 🚨 Change Detection Engine

Automatically compares scans to detect meaningful infrastructure changes:

- Domain starts/stops resolving
- MX records added or removed
- IP address changes
- Nameserver changes
- TLS certificate appears or changes
- Risk level escalation

### 🗂️ Investigation Queue

- Priority-sorted analyst triage queue (P1 → P4)
- Investigation statuses: New, Investigating, Likely Benign, Suspicious, Confirmed Threat, Closed
- Analyst notes with timestamps
- Multi-dimensional filtering

### 📌 Watchlist & Brand Monitoring

- Save monitored target domains
- Per-target Brand Exposure Score tracking
- Scan history with result restoration
- Side-by-side scan comparison

### 📤 IOC Export

- CSV and JSON export formats
- Export all candidates or suspicious-only
- Configurable suspicious definition (risk threshold or status-based)
- Ready for SIEM ingestion and analyst sharing

### 🔌 Reputation Provider Architecture

- Abstract provider interface for optional external enrichment
- Works fully without API keys (displays "Not Configured")
- Pluggable: add VirusTotal, URLVoid, or custom feeds without modifying core logic
- Results clearly separated from internal risk scoring

---

## Architecture

```mermaid
flowchart TD
    A[Target Domain Input] --> B[Permutation Engine]
    B --> B1[Character Mutations]
    B --> B2[Homoglyph Substitutions]
    B --> B3[TLD Variations]
    B --> B4[Keyboard-Neighbor]
    B --> B5[Word Additions]

    B1 & B2 & B3 & B4 & B5 --> C[Candidate Pool]

    C --> D[Enrichment Pipeline]
    D --> D1[DNS Checker\nA / AAAA / MX / NS]
    D --> D2[RDAP Checker\nRegistration Data]
    D --> D3[TLS Checker\nCertificate Analysis]
    D --> D4[Reputation Provider\nOptional / Pluggable]

    D1 & D2 & D3 & D4 --> E[Scoring Engine]

    E --> E1[Similarity Score\n0–100]
    E --> E2[Risk Score\n0–100 + Factors]
    E --> E3[Confidence Level\nLow / Medium / High]
    E --> E4[Analyst Priority\nP1 / P2 / P3 / P4]

    E1 & E2 & E3 & E4 --> F[Change Detector]
    F --> F1{Previous\nObservation?}
    F1 -->|Yes| F2[Diff Analysis\nChanges Recorded]
    F1 -->|No| F3[First Observation\nBaseline Established]

    F2 & F3 --> G[SQLite Persistence Layer]
    G --> G1[Candidates\nfirst_seen / last_seen]
    G --> G2[Observations\nPer-Scan Snapshots]
    G --> G3[Timeline Events\nActivity Log]
    G --> G4[Analyst Notes\nInvestigation Record]

    G1 & G2 & G3 & G4 --> H[Brand Exposure Score\nPer-Target Aggregate]

    H --> I[Analyst Interface]
    I --> I1[SOC Overview]
    I --> I2[Investigation Queue]
    I --> I3[Domain Detail Page]
    I --> I4[IOC Export\nCSV / JSON]
    I --> I5[Scan History\nComparison View]
```

### Data Model

```
targets ──────────┐
  id, domain      │
  display_name    │
  exposure_score  │
                  ▼
scans ────────────────────────────┐
  id, target_id                   │
  started_at, completed_at        │
  candidate_count, resolving_count│
  critical_count, p1_count        │
  exposure_score                  │
                  │               │
                  ▼               ▼
candidates ──────────────────────────────────────────────
  id, target_id, domain                                  
  mutation_type                                          
  first_seen  ← NEVER overwritten on rescan             
  last_seen   ← ALWAYS updated                          
                  │
                  ▼
observations (per-scan snapshots)
  dns_resolves, mx_configured, has_tls
  similarity_score, risk_score, risk_level
  confidence_level, priority
  risk_factors_json, evidence_coverage_json
                  │
          ┌───────┼────────┐
          ▼       ▼        ▼
      dns_records  tls_results  rdap_results
      timeline_events  changes  analyst_notes
```

---

## Screenshots

> Screenshots are generated from a live application run against example/fictional domains.  
> No real threat intelligence findings are depicted.

### SOC Overview Dashboard

```
┌──────────────────────────────────────────────────────────────────┐
│  SOC OVERVIEW                                                    │
│                                                                  │
│  P1 — Immediate  P2 — High  New Domains  Open Investigations    │
│       3               7          12              5               │
│                                                                  │
│  Changes (7d)   New MX (7d)   Watchlist Targets                 │
│       8               2              4                           │
│──────────────────────────────────────────────────────────────────│
│  PRIORITY INVESTIGATION QUEUE                                    │
│                                                                  │
│  Priority  Domain          Target       Risk  Similarity  Status │
│  P1        examp1e.com     example.com  86    94          New    │
│  P1        pay-pal.com     paypal.com   82    89          Invest │
│  P2        goog1e.com      google.com   74    91          New    │
│  P2        microsofft.com  ms.com       68    88          New    │
└──────────────────────────────────────────────────────────────────┘
```

### Domain Detail — Risk Explanation

```
┌──────────────────────────────────────────────────────────────────┐
│  examp1e.com                                                     │
│  Target: example.com                                            │
│                                                                  │
│  Risk: 86/100 [CRITICAL]  Similarity: 94/100                   │
│  Confidence: [HIGH]       Priority: [P1 — IMMEDIATE]            │
│  Status: [INVESTIGATING]                                         │
│──────────────────────────────────────────────────────────────────│
│  RISK FACTORS                                                    │
│                                                                  │
│  +25  Very high similarity (94/100)                             │
│  +20  Registered 4 days ago                                     │
│  +15  MX records configured                                     │
│  +10  Homoglyph/lookalike character substitution               │
│  +10  Domain resolves to an IP address                         │
│   +6  TLS certificate detected                                  │
│──────────────────────────────────────────────────────────────────│
│  EVIDENCE COVERAGE                                               │
│  ✓  DNS lookup completed                                         │
│  ✓  MX records queried                                           │
│  ✓  RDAP registration data retrieved                             │
│  ✓  Registration age available                                   │
│  ✓  TLS analysis completed                                       │
└──────────────────────────────────────────────────────────────────┘
```

### Evidence Timeline

```
┌──────────────────────────────────────────────────────────────────┐
│  EVIDENCE TIMELINE                                               │
│                                                                  │
│  ● 28 Jul 09:20  Domain first detected                          │
│  ● 28 Jul 09:20  DNS resolution observed                        │
│  ● 28 Jul 09:21  RDAP registration data retrieved               │
│  ● 28 Jul 09:21  MX configuration observed                      │
│  ● 28 Jul 09:22  TLS certificate detected (Let's Encrypt)       │
│  ● 28 Jul 09:23  Risk Score calculated: 86/100 — Critical       │
│  ◉ 29 Jul 08:14  IP address changed (infrastructure change)     │
└──────────────────────────────────────────────────────────────────┘
```

---

## Installation

### Prerequisites

| Requirement | Version | Purpose |
|---|---|---|
| Python | 3.9+ | Core runtime |
| pip | Latest | Package management |
| Git | Any | Repository cloning |

### Step 1 — Clone the Repository

```bash
git clone https://github.com/yourusername/typosquat-hunter.git
cd typosquat-hunter
```

### Step 2 — Create a Virtual Environment

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# macOS / Linux
python3 -m venv venv
source venv/bin/activate
```

### Step 3 — Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4 — Configure Environment (Optional)

```bash
# Copy the example environment file
cp .env.example .env

# Edit .env to add optional API keys for reputation providers
# The application runs fully without any API keys
notepad .env   # Windows
nano .env      # Linux / macOS
```

### Step 5 — Launch the Application

```bash
streamlit run app.py
```

The dashboard will open at `http://localhost:8501`

### Step 6 — Load Demo Data (Optional)

```bash
python db/demo_data.py
```

This seeds the database with clearly labeled **DEMO DATA** so you can explore all features without running live scans.

---

## Usage

### Basic Scan

1. Navigate to **New Scan** in the sidebar
2. Enter a target domain: `example.com`
3. Set candidate limit (default: 150)
4. Click **Start Scan**
5. Results appear in the **Investigation Queue**

### Advanced Scan with Watchlist

```
1. Go to Watchlist → Add target domain
2. Go to New Scan → select domain → configure limit → scan
3. Results are automatically persisted
4. Run again later → change detection fires automatically
```

### IOC Export

```
1. Go to IOC Export
2. Select: Export All or Suspicious Only
3. Choose format: CSV or JSON
4. Download

# CSV fields:
domain, risk_score, risk_level, similarity, confidence,
priority, status, first_seen, last_seen, target, mutation_type

# JSON structure:
{
  "domain": "examp1e.com",
  "target": "example.com",
  "similarity_score": 94,
  "risk_score": 86,
  "risk_level": "Critical",
  "confidence": "High",
  "priority": "P1",
  "status": "Investigating",
  "first_seen": "2026-07-28T09:20:00Z",
  "last_seen": "2026-07-28T09:22:00Z"
}
```

### Analyst Workflow

```
Scan → Review Investigation Queue
     → Open Domain Detail for high-priority candidates
     → Review Risk Explanation, Evidence Timeline, RDAP/DNS/TLS
     → Set Status (Investigating / Likely Benign / Suspicious)
     → Add Analyst Note
     → Export IOCs for confirmed threats
     → Re-scan to detect infrastructure changes
```

### Running Tests

```bash
pytest tests/ -v
```

---

## Project Structure

```
typosquat-hunter/
│
├── app.py                          # Main Streamlit application controller
│
├── config/                         # All scoring constants — no magic numbers elsewhere
│   ├── similarity_config.py        # Similarity weights: edit distance, mutation bonuses, TLD
│   ├── risk_weights.py             # Risk factor weights and tier thresholds
│   ├── confidence_config.py        # Evidence source weights → Low/Medium/High
│   ├── priority_rules.py           # P1–P4 decision table (rules-based)
│   ├── exposure_weights.py         # Brand Exposure Score formula
│   └── change_rules.py             # Change type → severity mapping
│
├── core/                           # Business logic (no Streamlit dependencies)
│   ├── permutation.py              # 9-technique domain permutation engine
│   ├── similarity.py               # Similarity Score: edit distance + mutation detection
│   ├── risk.py                     # Risk Score: weighted factor aggregation
│   ├── confidence.py               # Confidence Level: evidence coverage analysis
│   ├── priority.py                 # Analyst Priority: rules-based P1–P4 assignment
│   ├── exposure.py                 # Brand Exposure Score: normalised target-level aggregate
│   ├── dns_checker.py              # DNS A/AAAA/MX/NS resolution (dnspython + socket fallback)
│   ├── rdap_checker.py             # RDAP registration data (whoisit + rdap.org fallback)
│   ├── tls_checker.py              # TLS certificate extraction (ssl module)
│   ├── change_detector.py          # Diff engine: compares observations, emits change records
│   └── reputation.py               # Abstract ReputationProvider interface + cache
│
├── db/                             # Data persistence layer
│   ├── schema.py                   # SQLite DDL: 12 tables, indexes, schema versioning
│   ├── database.py                 # All CRUD operations: first_seen preservation, SOC queries
│   └── demo_data.py                # Demo dataset seeder (clearly labeled DEMO DATA)
│
├── pages/                          # Streamlit page modules (one per navigation item)
│   ├── soc_overview.py             # SOC Overview: metrics, priority queue, recent changes
│   ├── new_scan.py                 # New Scan: pipeline, progress, results
│   ├── investigation_queue.py      # Queue: filters, status updates, analyst notes
│   ├── domain_detail.py            # Domain Detail: full analysis view
│   ├── watchlist.py                # Watchlist: target management, exposure scores
│   ├── scan_history.py             # Scan History: result restoration, comparison
│   ├── changes.py                  # Changes: cross-target change feed
│   ├── ioc_export.py               # IOC Export: CSV/JSON with configurable filters
│   └── methodology.py              # Methodology: scoring documentation, limitations
│
├── ui/                             # UI design system
│   ├── styles.py                   # CSS: neutral palette, compact tables, risk colors
│   └── components.py               # Reusable components: badges, timeline, risk factors
│
├── tests/                          # Automated test suite
│   ├── test_similarity.py          # Similarity boundary tests
│   ├── test_risk.py                # Risk score and factor tests
│   ├── test_confidence.py          # Confidence level assignment tests
│   ├── test_priority.py            # Priority rule tests (P1–P4 coverage)
│   ├── test_exposure.py            # Brand Exposure Score boundary tests
│   ├── test_change_detection.py    # Change detection: DNS/MX/IP/TLS
│   ├── test_persistence.py         # first_seen preservation, last_seen update
│   └── test_export.py              # CSV/JSON export format validation
│
├── data/                           # SQLite database (auto-created on first run)
│   └── typosquat.db
│
├── docs/
│   ├── medium-article.md           # Engineering writeup
│   └── linkedin-post.md
│
├── .env.example                    # Environment variable template (no real keys)
├── requirements.txt
└── README.md
```

---

## Detection Techniques

Typosquat Hunter implements 9 systematic mutation techniques used by threat actors when registering lookalike domains:

### 1. Character Deletion

Remove one character at a time from the domain label.

```
paypal.com → payal.com, paypl.com, paypa.com
```

### 2. Character Insertion

Insert a character at every possible position.

```
paypal.com → ppaypal.com, paaypal.com, paypal1.com
```

### 3. Character Substitution

Replace each character with every other alphanumeric character.

```
paypal.com → qaypal.com, oaypal.com, p4ypal.com
```

### 4. Adjacent Transposition

Swap adjacent characters — mirrors the most common typing errors.

```
paypal.com → apypal.com, pyapal.com, paypla.com
```

### 5. Character Duplication

Double any single character in the domain.

```
paypal.com → paaypal.com, payypal.com, payppal.com
```

### 6. Keyboard-Neighbor Substitution

Replace each character with its physical QWERTY keyboard neighbor.

```
paypal.com → oaypal.com (p→o), paypak.com (l→k), paypal.com → paypsl.com (a→s)
```

The full QWERTY adjacency map is maintained in `core/permutation.py`.

### 7. Homoglyph Substitution

Substitute visually identical or similar characters — particularly effective against users reading URLs quickly.

```
paypal.com → paypa1.com   (l → 1)
paypal.com → paypaI.com   (l → I, capital i)
example.com → examp1e.com (l → 1)
google.com  → g00gle.com  (o → 0)
```

### 8. TLD Variation

Substitute the top-level domain while keeping the second-level domain identical.

```
paypal.com → paypal.net, paypal.org, paypal.io, paypal.co
paypal.com → paypal.online, paypal.store, paypal.support
```

### 9. Hyphenation & Word Addition

Insert hyphens or prepend/append common phishing-relevant keywords.

```
paypal.com → pay-pal.com
paypal.com → securepaypal.com, paypallogin.com, paypalverify.com
```

---

## Scoring System

### Similarity Score (0–100)

Measures visual/structural resemblance only. No infrastructure signals.

| Component | Max Points | Description |
|---|---|---|
| Levenshtein distance | 70 | Normalised edit distance between domain labels |
| Mutation bonus | 15 | Additional points for deceptive techniques (homoglyph, keyboard) |
| TLD match bonus | 8 | Same TLD as target |

**Similarity Bands:**

| Score | Band |
|---|---|
| 85–100 | Very High |
| 70–84 | High |
| 50–69 | Medium |
| 25–49 | Low |
| 0–24 | Very Low |

### Risk Score (0–100)

Aggregates observed infrastructure evidence with weighted factors.

| Factor | Max Points | Condition |
|---|---|---|
| Similarity contribution | 25 | Tiered: ≥85 → 25pts, ≥70 → 18pts, ≥50 → 10pts |
| Registration recency | 20 | ≤7 days → 20pts, ≤30 → 15pts, ≤90 → 8pts |
| MX records configured | 15 | Active email infrastructure |
| Deceptive mutation | 10 | Homoglyph or keyboard-neighbor technique |
| DNS resolution | 10 | Domain actively resolves |
| TLS certificate | 6 | Certificate present on port 443 |
| Nameserver change | 5 | NS records changed since last scan |

**Risk Levels:**

| Score | Level |
|---|---|
| 80–100 | Critical |
| 60–79 | High |
| 30–59 | Medium |
| 0–29 | Low |

All weights are configurable in `config/risk_weights.py`.

### Confidence Level

| Score | Level | Meaning |
|---|---|---|
| 5–6 | High | DNS + MX + RDAP + Age + TLS all available |
| 3–4 | Medium | Partial evidence |
| 0–2 | Low | Limited data; assessment may be incomplete |

> A high-risk, low-confidence result is **not automatically suppressed**. It remains visible so analysts can investigate further.

### Analyst Priority

| Priority | Assigned When |
|---|---|
| **P1 — Immediate** | Critical risk (any confidence), or High risk + High confidence + MX active |
| **P2 — High** | High risk with any confidence, or High risk + gather evidence |
| **P3 — Medium** | Medium risk |
| **P4 — Low** | Low risk |

Priority does **not** imply maliciousness — it indicates analyst attention urgency.

### Brand Exposure Score (0–100)

Per-target aggregate. Normalised to prevent score inflation from generating more permutations.

| Signal | Weight |
|---|---|
| Critical candidate ratio | 30% |
| High-risk candidate ratio | 20% |
| Resolving domain ratio | 15% |
| MX-enabled ratio | 15% |
| Recently registered ratio | 10% |
| P1 candidate ratio | 5% |
| Recent infrastructure changes | 5% |

---

## Security Use Cases

### 🛡️ Blue Team / SOC Operations

- Monitor brand domains continuously and triage alerts by analyst priority
- Track infrastructure changes (new MX, new DNS activation) across scans
- Maintain investigation records with persistent notes and status tracking
- Export IOC lists for SIEM ingestion

### 🔍 Threat Hunting

- Proactively discover lookalike infrastructure before it is used in attacks
- Compare scan results over time to identify campaigns (coordinated domain registrations)
- Correlate MX activation patterns with phishing campaign timelines

### 🏢 Brand Protection

- Monitor competitor brand domains registered by third parties
- Track domain registration recency to catch newly registered lookalikes early
- Quantify brand exposure with the Brand Exposure Score

### 🔴 Red Team Assessments

- Enumerate realistic lookalike domains available for authorized phishing simulations
- Identify which domains would score highest on similarity and deception potential
- Generate IOC reports for authorized engagement documentation

### 💰 Bug Bounty Reconnaissance

- Map domain impersonation surface during reconnaissance phases
- Document discovered typosquat infrastructure as supporting evidence
- Produce structured reports for submission

---

## Output Examples

### CSV Export

```csv
domain,risk_score,risk_level,similarity,confidence,priority,status,first_seen,last_seen,target,mutation_type
examp1e.com,86,Critical,94,High,P1,Investigating,2026-07-28T09:20:00Z,2026-07-28T09:22:00Z,example.com,homoglyph_substitution
exam-ple.com,52,Medium,78,High,P3,New,2026-07-28T09:20:00Z,2026-07-28T09:20:00Z,example.com,hyphenation
exaample.com,34,Medium,82,Medium,P3,New,2026-07-28T09:20:00Z,2026-07-28T09:20:00Z,example.com,character_duplication
```

### JSON Export

```json
{
  "export_metadata": {
    "generated_at": "2026-07-28T10:00:00Z",
    "filter": "suspicious_only",
    "min_risk": 60,
    "total_records": 3
  },
  "candidates": [
    {
      "domain": "examp1e.com",
      "target": "example.com",
      "similarity_score": 94,
      "risk_score": 86,
      "risk_level": "Critical",
      "confidence": "High",
      "priority": "P1",
      "status": "Investigating",
      "mutation_type": "homoglyph_substitution",
      "dns_resolves": true,
      "mx_configured": true,
      "has_tls": true,
      "first_seen": "2026-07-28T09:20:00Z",
      "last_seen": "2026-07-28T09:22:00Z",
      "risk_factors": [
        {"factor": "similarity", "points": 25, "description": "Very high similarity (94/100)"},
        {"factor": "registration_age", "points": 20, "description": "Registered 4 days ago"},
        {"factor": "mx_configured", "points": 15, "description": "MX records configured"},
        {"factor": "homoglyph_technique", "points": 10, "description": "Homoglyph substitution: '1' replacing 'l'"},
        {"factor": "dns_resolves", "points": 10, "description": "Domain resolves to an IP address"},
        {"factor": "tls_present", "points": 6, "description": "TLS certificate detected"}
      ]
    }
  ]
}
```

### Change Detection Alert

```
INFRASTRUCTURE CHANGE DETECTED
──────────────────────────────
Domain:       examp1e.com
Target:       example.com
Change Type:  MX Records Added
Severity:     HIGH
Detected:     29 Jul 2026 08:14

Previous: None (no MX configured)
Current:  mail.protonmail.ch, mailsec.protonmail.ch

Recommended: Review potential email impersonation risk.
             Active MX on a high-similarity domain warrants immediate investigation.
```

---

## Performance

| Metric | Value | Notes |
|---|---|---|
| Permutation speed | ~500 candidates/sec | In-memory generation, no network |
| DNS lookup latency | 200–800ms per domain | Dependent on resolver, network |
| RDAP query latency | 1–3s per domain | Only queried for high-similarity or resolving candidates |
| TLS handshake | 1–4s per domain | Only attempted for resolving candidates |
| Full scan (150 candidates) | ~3–8 minutes | Varies by network and RDAP availability |
| Database write throughput | >1,000 records/sec | SQLite WAL mode |

### Optimization Strategies

- **Selective enrichment**: RDAP only queried for similarity ≥50 or resolving candidates
- **TLS only on resolving**: TLS handshakes attempted only if DNS resolves
- **WAL mode**: SQLite Write-Ahead Logging for concurrent reads during scans
- **Configurable limits**: Candidate count adjustable per scan (20–500)
- **Caching**: Reputation results cached for 24 hours per provider

---

## Roadmap

The following capabilities are documented as future enhancements. None are currently implemented unless stated.

| Feature | Status | Description |
|---|---|---|
| Scheduled monitoring | Planned | Background periodic rescans with change alerting |
| REST API | Planned | Programmatic access to all platform data |
| ML-based deception scoring | Planned | Train on confirmed phishing domain datasets |
| Threat intelligence feed integration | Planned | MISP, OpenCTI, STIX/TAXII ingestion |
| VirusTotal reputation provider | Architecture ready | Implement `ReputationProvider` subclass |
| DMARC/SPF analysis | Planned | Email authentication posture for MX-enabled candidates |
| Passive DNS integration | Planned | Historical resolution data |
| Web scraping (content similarity) | Planned | Detect copied brand content |
| Docker deployment | Planned | Containerised deployment with persistent volume |
| Multi-user authentication | Planned | Analyst identity management |

---

## Contributing

Contributions are welcome. Please follow this workflow:

### Getting Started

```bash
git clone https://github.com/yourusername/typosquat-hunter.git
cd typosquat-hunter
python -m venv venv && source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
```

### Development Guidelines

1. **Scoring constants belong in `config/`** — never hardcode weights in core logic
2. **Core modules must have no Streamlit imports** — keep UI and logic separated
3. **Database changes require schema version bump** — update `db/schema.py`
4. **New enrichment sources must handle failures gracefully** — timeouts, errors, missing data
5. **Reputation results are never treated as ground truth** — always display source + timestamp
6. **Demo data must be clearly labeled** — never present fabricated findings as real

### Submitting a Pull Request

```bash
# Create a feature branch
git checkout -b feature/your-feature-name

# Write tests for new functionality
pytest tests/ -v

# Verify all scoring boundaries hold
# 0 ≤ Similarity ≤ 100
# 0 ≤ Risk ≤ 100
# 0 ≤ Exposure ≤ 100
# Priority ∈ {P1, P2, P3, P4}
# Confidence ∈ {Low, Medium, High}

# Commit and push
git add .
git commit -m "feat: brief description of change"
git push origin feature/your-feature-name

# Open a Pull Request on GitHub
```

### Reporting Issues

Please include:
- Python version (`python --version`)
- Operating system
- Full error traceback
- Steps to reproduce

---

## Methodology

Typosquat Hunter uses transparent, configurable, and explainable scoring. Full methodology documentation is available in the in-application **Methodology** page, covering:

- How the Similarity Score is computed
- How the Risk Score factors are weighted
- How Confidence reflects evidence coverage
- How Analyst Priority is assigned
- How Brand Exposure is aggregated
- How change detection works
- Known limitations and edge cases

**Important limitation:** A Critical Risk Score indicates that multiple suspicious characteristics were observed. It does **not** establish that the domain is malicious. Risk scoring is heuristic — it should inform analyst investigation, not replace it.

All scoring logic is centralized in `config/` and `core/`. No scoring constants are scattered throughout the codebase.

---

## Disclaimer

**Typosquat Hunter is a defensive cybersecurity tool.**

This software is intended exclusively for:
- Authorized security assessments of your own infrastructure
- Brand protection monitoring for domains you own or are authorized to monitor
- Defensive threat intelligence and SOC operations
- Educational research and cybersecurity portfolio development

**This tool does not:**
- Provide capabilities for offensive attacks
- Automatically block or take down any domain
- Access private registration data beyond public RDAP records
- Confirm that any domain is malicious — that determination requires analyst judgment

**Users are solely responsible** for ensuring their use of this tool complies with applicable laws, organizational policies, and the terms of service of any queried data source.

The authors accept no liability for misuse of this software.

---

## License

```
MIT License

Copyright (c) 2026 Typosquat Hunter Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<div align="center">

**Built for security analysts who need explainable, actionable, and defensible domain intelligence.**

*Typosquat Hunter does not make blocking decisions. It helps analysts make informed ones.*

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)](https://streamlit.io)
[![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://sqlite.org)
[![License](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)](LICENSE)

</div>
