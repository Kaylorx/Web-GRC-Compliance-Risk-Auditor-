# Web GRC Compliance & Risk Auditor

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Framework](https://img.shields.io/badge/Framework-ISO%2FIEC%2027001-1B365D)](https://www.iso.org/standard/27001.html)
[![Output](https://img.shields.io/badge/Report-Excel%20(.xlsx)-217346?logo=microsoftexcel&logoColor=white)]()

> **Compliance-as-Code for Web Endpoints:** A lightweight Python script (`webgrc.py`) that performs non-intrusive security and governance checks on a target website and outputs a formatted, multi-tab **ISO/IEC 27001** assessment workbook (`Website_GRC_Assessment.xlsx`).

---

## Overview

Traditional GRC assessments often separate technical findings from compliance documentation. `webgrc.py` bridges that gap by inspecting passive HTTP responses, TLS certificates, cookie flags, and privacy disclosures, then automatically generating:

1. **`1_Risk_Register`** — Scored risks (`Likelihood × Impact`), severity ratings (`Critical`, `High`, `Medium`, `Low`), ISO/IEC 27001 Annex A control mappings, remediation steps, and residual risk scores.
2. **`2_ISO27001_Gap_Analysis`** — Control-by-control compliance status (`Compliant`, `Partial`, `Non-Compliant`) paired with technical evidence and action plans.
3. **`3_Security_Policy`** — A baseline Web Application & Public Asset Security Policy scoped to the audited hostname.

---

## Security & Compliance Checks

| Check Area | What `webgrc.py` Inspects | ISO 27001 Mapping |
| :--- | :--- | :--- |
| **HTTPS Enforcement** | Verifies whether the final resolved URL uses HTTPS | `A.8.24` |
| **TLS Certificate** | Validates certificate chain/reachability and days remaining before expiry | `A.8.24` / `A.8.20` |
| **Security Headers** | Checks for `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options` | `A.8.20` / `A.8.28` / `A.8.9` |
| **Server Banner** | Flags `Server` headers that expose software version numbers | `A.8.9` |
| **Cookie Attributes** | Inspects response cookies for `Secure` and `HttpOnly` flags | `A.8.5` / `A.8.24` |
| **Privacy Notice** | Checks the landing page for privacy policy or data protection references | `A.5.34` |

---

## Quick Start

### 1. Install Dependencies
```bash
pip install requests pandas openpyxl