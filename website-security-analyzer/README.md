# 🛡️ Enterprise Website Security Assessment Platform

A commercial-grade, defensive cybersecurity application designed for SOC Analysts, Security Consultants, and VAPT Teams. The platform delivers non-intrusive public web configuration auditing, technology stack fingerprinting, version disclosure detection, and vulnerability intelligence mapping (CVE lookup).

---

## 🌟 Key Features & Architectural Capabilities

1. **🎨 Enterprise Dark Slate UI/UX (`ui_components.py`)**
   - Professional dark theme inspired by commercial SOC platforms (Qualys, Tenable, SentinelOne).
   - Minimalist status badges, metric widgets, and responsive layouts.

2. **🧭 11-Page Enterprise Navigation System (`main.py`)**
   - **🏠 Landing Page**: Executive overview, capabilities, ethical boundaries, scan limitations, and legal disclaimer.
   - **🎯 Target Assessment**: Interactive target launcher with domain validation and progress tracking.
   - **📊 Executive Dashboard**: Security Score, Letter Grade (A+ to F), Risk Level, Key Metric Widgets, and Findings Count.
   - **📈 Risk Analytics**: Interactive bar charts for severity distribution and section scores.
   - **💻 Technology Detection**: Matrix of web servers, runtimes, CMS, and version banners.
   - **🔒 TLS & SSL Analysis**: Expiration countdown, issuer, supported TLS protocols, and HSTS status.
   - **🛡️ Security Headers**: Severity-rated header audit (`CSP`, `HSTS`, `X-Frame-Options`, `Referrer-Policy`, etc.).
   - **🍪 Cookie Security**: Flag compliance audit (`Secure`, `HttpOnly`, `SameSite`).
   - **📁 CMS Exposure**: Public CMS endpoint disclosure check (`WordPress`, `Drupal`, `Joomla`).
   - **⚠️ Vulnerability Intelligence**: Mapped public CVE records with search bar and severity filter checkboxes.
   - **📥 Report Generation**: One-click corporate **PDF** & **TXT** report download buttons.
   - **ℹ️ About & Methodology**: Risk scoring model, Letter Grade scale, and defensive scope statement.

3. **💯 Commercial Letter Grade Engine (`security_score.py`)**
   - **Grade A+ (95–100)**: Exceptional Defensive Posture (0 High/Critical Findings).
   - **Grade A  (90–94)**: Strong Defensive Posture (Low Risk).
   - **Grade B  (80–89)**: Adequate Posture (Minor Warnings).
   - **Grade C  (70–79)**: Moderate Risk (Medium Impact Issues).
   - **Grade D  (50–69)**: High Risk (Version Disclosures / Missing Headers).
   - **Grade F  (Below 50)**: Critical Risk (Active Disclosed CVEs / Unencrypted HTTP).

4. **⚠️ Vulnerability Intelligence with Search (`cve_lookup.py`)**
   - Real-time text search (CVE ID, technology name, keyword) and severity filter checkboxes (`Critical`, `High`, `Medium`, `Low`, `Informational`).

5. **📄 Corporate Report Exporters (`report_generator.py`)**
   - Corporate-styled PDF executive reports complete with grade badges, tech inventory tables, CVE vulnerability tables, and remediation plans.

---

## 📂 Project Architecture

```
website-security-analyzer/
├── main.py                # Enterprise Streamlit Platform (11 Navigation Views)
├── ui_components.py       # Enterprise Dark Theme CSS, Badges, Cards, and Layout Helpers
├── security_score.py      # Letter Grade (A+ to F) & Risk Classification Engine
├── cve_lookup.py          # Vulnerability Intelligence Module with Search & Filter
├── tech_detector.py       # Technology Stack & Version Disclosure Fingerprinter
├── cms_checker.py         # CMS Endpoint Exposure Inspector
├── tls_checker.py         # TLS Protocol & HSTS Preloading Inspector
├── ssl_checker.py         # SSL Certificate Inspector
├── headers_checker.py     # HTTP Security Headers Inspector
├── cookies_checker.py     # Cookie Security Inspector
├── report_generator.py   # Corporate PDF & TXT Report Exporters
├── utils.py               # URL Parsing & Reachability Pre-checks
├── requirements.txt       # Dependencies (requests, streamlit, fpdf2, altair, pandas, beautifulsoup4)
└── README.md              # Documentation & Portfolio Guide
```

---

## 🚀 Setup & Execution

### Windows
```bash
pip install -r requirements.txt
streamlit run main.py
```

### Kali Linux
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
streamlit run main.py
```

Open browser at `http://localhost:8501`.

---

## 🛡️ Legal Disclaimer & Ethical Boundaries

> [!IMPORTANT]
> This platform strictly performs **passive, non-intrusive public web configuration auditing**.
> - ❌ Does **NOT** execute payloads or conduct vulnerability exploitation.
> - ❌ Does **NOT** perform brute forcing, directory fuzzing, or port scanning.
> - ❌ Does **NOT** perform SQL injection, XSS testing, or authentication bypasses.
