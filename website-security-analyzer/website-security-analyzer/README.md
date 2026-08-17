# 🛡️ Website Security Analyzer

A modern, defensive Python security application designed to analyze publicly accessible website security configurations without performing any penetration testing or vulnerability exploitation.

It inspects HTTP/HTTPS redirection, SSL/TLS certificate details, critical security headers, cookie security flags, and public indexer configuration files, computing a comprehensive **Security Score (0–100)** and generating exportable **PDF & TXT audit reports**.

---

## 🌟 Key Features

1. **🔒 HTTPS & Redirection Check**
   - Verifies HTTPS protocol usage.
   - Tests if plain `http://` traffic automatically redirects to secure `https://`.

2. **🛡️ Security Headers Analysis**
   Checks presence and configuration of 6 critical HTTP security headers:
   - `Content-Security-Policy (CSP)`
   - `Strict-Transport-Security (HSTS)`
   - `X-Frame-Options`
   - `X-Content-Type-Options`
   - `Referrer-Policy`
   - `Permissions-Policy`

3. **📜 SSL Certificate Information**
   - Certificate Issuer & Common Name (CN).
   - Issued Date and Expiration Date.
   - Days remaining countdown with expiration warnings.

4. **🍪 Cookie Security Analysis**
   - Checks set cookies for `Secure` flag, `HttpOnly` flag, and `SameSite` attribute (Strict/Lax/None).

5. **📁 Public Configuration Files**
   - Verifies availability of `robots.txt` and `sitemap.xml` indexer files.

6. **📊 Website Metadata**
   - HTTP Status Code, Server header disclosure, Content-Type, and response latency (ms).

7. **💯 Security Score & Grading System**
   - Evaluates a weighted score out of 100 with category breakdown:
     - **Excellent (90–100)** 🛡️
     - **Good (70–89)** ✅
     - **Needs Improvement (50–69)** ⚠️
     - **Poor (Below 50)** ❌
   - Generates actionable defensive remediation steps for missing controls.

8. **📥 Report Generation**
   - One-click export for formatted **TXT** and **PDF** audit reports.

---

## 📂 Project Structure

```
website-security-analyzer/
├── main.py                # Streamlit dark-mode web interface & workflow controller
├── utils.py               # URL validation, domain extraction, and reachability pre-checks
├── ssl_checker.py         # SSL/TLS Certificate socket inspector
├── headers_checker.py     # HTTP headers, HTTPS redirection & public file checker
├── cookies_checker.py     # Cookie security flag evaluator (Secure, HttpOnly, SameSite)
├── security_score.py      # Weighted scoring engine & grade calculation
├── report_generator.py   # Exporter for TXT and PDF report generation
├── requirements.txt       # Python package dependencies
└── README.md              # Project documentation & usage guide
```

---

## 🚀 Quick Start & Installation

### Prerequisites
- Python 3.8 or higher installed on your system.

### 1. Clone or Navigate to Project Directory
```bash
cd website-security-analyzer
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Launch the Application
```bash
streamlit run main.py
```

The application will open automatically in your web browser at `http://localhost:8501`.

---

## 🛡️ Security Headers Reference

| Header | Risk Level | Purpose |
| :--- | :--- | :--- |
| **Content-Security-Policy** | High | Prevents XSS and unauthorized script execution. |
| **Strict-Transport-Security** | High | Forces browsers to communicate exclusively over HTTPS. |
| **X-Frame-Options** | Medium | Protects against Clickjacking framing attacks. |
| **X-Content-Type-Options** | Medium | Disables MIME type sniffing by browsers. |
| **Referrer-Policy** | Low | Controls sensitive query info in HTTP Referer headers. |
| **Permissions-Policy** | Low | Restricts access to browser features (camera, mic, GPS). |

---

## ⚠️ Defensive Scope & Ethics Disclaimer

> [!IMPORTANT]
> This application is strictly designed for **defensive security auditing and configuration analysis**.
> - ❌ Does **NOT** perform vulnerability exploitation or payload injection.
> - ❌ Does **NOT** conduct directory brute-forcing or port scanning.
> - ❌ Does **NOT** attempt SQLi, XSS, or unauthorized access bypasses.
>
> All checks consist of standard HTTP requests and public SSL certificate inspection, equivalent to inspecting website response headers in a standard browser developer tool.
