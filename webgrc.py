import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
import pandas as pd
from openpyxl import load_workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter


def normalize_url(target: str) -> str:
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    return target


def check_ssl_expiry(hostname: str, port: int = 443):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry_dt - datetime.now(timezone.utc)).days
                return True, days_left, expiry_dt.strftime("%Y-%m-%d")
    except Exception as e:
        return False, -1, str(e)


def audit_website(target_url: str):
    url = normalize_url(target_url)
    parsed = urlparse(url)
    hostname = parsed.hostname

    findings = []

    # 1. Fetch Website Headers & Content (Passive HTTP GET)
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True, headers={"User-Agent": "GRC-Compliance-Scanner/1.0"})
        headers = {k.lower(): v for k, v in resp.headers.items()}
        final_url = resp.url
        html_lower = resp.text.lower()
        cookies = resp.cookies
    except Exception as e:
        raise RuntimeError(f"Unable to reach {url}: {e}")

    # Check A: HTTPS Enforcement
    uses_https = final_url.startswith("https://")
    findings.append({
        "Control ID": "A.8.24",
        "Control Name": "Use of Cryptography (HTTPS Enforcement)",
        "Check": "Website redirects to and serves content over HTTPS",
        "Status": "Compliant" if uses_https else "Non-Compliant",
        "Evidence": f"Final URL: {final_url}",
        "Asset": hostname,
        "Threat": "Man-in-the-Middle (MitM) Traffic Interception",
        "Vulnerability": "Unencrypted HTTP transport allows credential and session sniffing",
        "Likelihood": 1 if uses_https else 4,
        "Impact": 5,
        "Remediation": "Enforce 301 redirect from HTTP to HTTPS across all endpoints."
    })

    # Check B: SSL/TLS Certificate Validity
    ssl_ok, days_left, ssl_info = check_ssl_expiry(hostname)
    if ssl_ok and days_left > 30:
        ssl_status = "Compliant"
        ssl_like = 1
    elif ssl_ok and days_left >= 0:
        ssl_status = "Partial"
        ssl_like = 3
    else:
        ssl_status = "Non-Compliant"
        ssl_like = 5

    findings.append({
        "Control ID": "A.8.24 / A.8.20",
        "Control Name": "TLS Certificate Lifecycle Management",
        "Check": "Valid SSL/TLS certificate with >30 days before expiration",
        "Status": ssl_status,
        "Evidence": f"Expires: {ssl_info} ({days_left} days left)" if ssl_ok else f"SSL Error: {ssl_info}",
        "Asset": f"{hostname}:443",
        "Threat": "Service Outage / Browser Trust Warning / MitM",
        "Vulnerability": "Expired or misconfigured TLS certificate",
        "Likelihood": ssl_like,
        "Impact": 4,
        "Remediation": "Automate TLS certificate renewal (e.g., Let's Encrypt / ACM) at least 30 days prior to expiry."
    })

    # Check C: Security Headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)
    sec_headers = [
        ("strict-transport-security", "A.8.20", "HTTP Strict Transport Security (HSTS)",
         "Protocol Downgrade Attack", "Missing Strict-Transport-Security header", 3, 4,
         "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header."),
        ("content-security-policy", "A.8.28", "Secure Coding — Content Security Policy (CSP)",
         "Cross-Site Scripting (XSS) & Data Injection", "Missing Content-Security-Policy header", 4, 4,
         "Define and enforce a restrictive Content-Security-Policy header."),
        ("x-frame-options", "A.8.28", "Clickjacking Protection (X-Frame-Options)",
         "UI Redressing / Clickjacking", "Missing X-Frame-Options or frame-ancestors directive", 3, 3,
         "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN'."),
        ("x-content-type-options", "A.8.9", "Configuration Management (MIME Sniffing)",
         "MIME-Type Confusion Attack", "Missing X-Content-Type-Options: nosniff header", 2, 3,
         "Set 'X-Content-Type-Options: nosniff' on all responses.")
    ]

    for hdr, ctrl_id, ctrl_name, threat, vuln, lik, imp, rem in sec_headers:
        present = hdr in headers
        findings.append({
            "Control ID": ctrl_id,
            "Control Name": ctrl_name,
            "Check": f"HTTP response includes '{hdr}'",
            "Status": "Compliant" if present else "Non-Compliant",
            "Evidence": f"{hdr}: {headers[hdr][:80]}" if present else "Header not found in response",
            "Asset": hostname,
            "Threat": threat,
            "Vulnerability": vuln,
            "Likelihood": 1 if present else lik,
            "Impact": imp,
            "Remediation": rem
        })

    # Check D: Server Banner Information Disclosure
    server_hdr = headers.get("server", "")
    exposes_version = any(ch.isdigit() for ch in server_hdr)
    findings.append({
        "Control ID": "A.8.9",
        "Control Name": "System Hardening & Banner Minimization",
        "Check": "Web server header avoids disclosing exact software versions",
        "Status": "Non-Compliant" if exposes_version else "Compliant",
        "Evidence": f"Server header: '{server_hdr}'" if server_hdr else "Server header hidden",
        "Asset": hostname,
        "Threat": "Targeted Exploit Reconnaissance",
        "Vulnerability": "Detailed server version banner aids attacker fingerprinting",
        "Likelihood": 3 if exposes_version else 1,
        "Impact": 3,
        "Remediation": "Suppress version tokens in web server configuration (e.g., 'server_tokens off;' in Nginx)."
    })

    # Check E: Cookie Security Flags (Secure & HttpOnly)
    insecure_cookies = [c.name for c in cookies if not c.secure or not c.has_nonstandard_attr("HttpOnly")]
    if len(cookies) == 0:
        cookie_status = "Compliant"
        cookie_ev = "No cookies set on initial landing request"
        cookie_lik = 1
    elif not insecure_cookies:
        cookie_status = "Compliant"
        cookie_ev = f"All {len(cookies)} cookie(s) enforce Secure/HttpOnly"
        cookie_lik = 1
    else:
        cookie_status = "Partial"
        cookie_ev = f"Cookies missing Secure/HttpOnly: {', '.join(insecure_cookies)}"
        cookie_lik = 3

    findings.append({
        "Control ID": "A.8.5 / A.8.24",
        "Control Name": "Session & Cookie Security Controls",
        "Check": "Cookies configured with Secure and HttpOnly attributes",
        "Status": cookie_status,
        "Evidence": cookie_ev,
        "Asset": hostname,
        "Threat": "Session Hijacking",
        "Vulnerability": "Cookies accessible via client-side scripts or cleartext requests",
        "Likelihood": cookie_lik,
        "Impact": 4,
        "Remediation": "Set 'Secure', 'HttpOnly', and 'SameSite=Lax/Strict' flags on all session cookies."
    })

    # Check F: Privacy Policy / Data Protection Notice (DPDP Act / GDPR Alignment)
    has_privacy = "privacy policy" in html_lower or "privacy notice" in html_lower or "data protection" in html_lower
    findings.append({
        "Control ID": "A.5.34",
        "Control Name": "Privacy and Protection of PII (DPDP / GDPR)",
        "Check": "Publicly accessible Privacy Policy / Notice linked on homepage",
        "Status": "Compliant" if has_privacy else "Non-Compliant",
        "Evidence": "Privacy notice reference detected on page" if has_privacy else "No privacy policy link found on landing page",
        "Asset": hostname,
        "Threat": "Regulatory Non-Compliance & Fines (DPDP Act / GDPR)",
        "Vulnerability": "Missing user transparency notice for personal data collection",
        "Likelihood": 1 if has_privacy else 4,
        "Impact": 4,
        "Remediation": "Publish a clear Privacy Notice detailing data collection purpose, retention, and grievance contact."
    })

    return hostname, findings


def get_rating(score: int) -> str:
    if score >= 15:
        return "Critical"
    elif score >= 10:
        return "High"
    elif score >= 5:
        return "Medium"
    return "Low"


def build_grc_workbook(target_url: str, output_file: str = "Website_GRC_Assessment.xlsx"):
    hostname, findings = audit_website(target_url)
    scan_date = datetime.now().strftime("%Y-%m-%d")

    # --- TAB 1: RISK REGISTER (Only Non-Compliant & Partial items become active risks) ---
    risk_rows = []
    risk_counter = 1
    for f in findings:
        if f["Status"] in ("Non-Compliant", "Partial"):
            inherent = f["Likelihood"] * f["Impact"]
            res_lik = 1
            res_imp = max(2, f["Impact"] - 1)
            residual = res_lik * res_imp
            risk_rows.append({
                "Risk ID": f"RSK-{risk_counter:03d}",
                "Target Asset": f["Asset"],
                "Threat": f["Threat"],
                "Vulnerability": f["Vulnerability"],
                "Evidence Found": f["Evidence"],
                "Likelihood (1-5)": f["Likelihood"],
                "Impact (1-5)": f["Impact"],
                "Inherent Score": inherent,
                "Inherent Rating": get_rating(inherent),
                "ISO 27001 Control": f["Control ID"],
                "Remediation Action": f["Remediation"],
                "Residual Score": residual,
                "Residual Rating": get_rating(residual),
                "Status": "Open"
            })
            risk_counter += 1

    if not risk_rows:
        risk_rows.append({
            "Risk ID": "RSK-000", "Target Asset": hostname, "Threat": "No High/Medium External Header Risks Found",
            "Vulnerability": "N/A", "Evidence Found": "All baseline checks passed",
            "Likelihood (1-5)": 1, "Impact (1-5)": 2, "Inherent Score": 2, "Inherent Rating": "Low",
            "ISO 27001 Control": "N/A", "Remediation Action": "Maintain periodic monitoring",
            "Residual Score": 2, "Residual Rating": "Low", "Status": "Closed"
        })

    df_risks = pd.DataFrame(risk_rows)

    # --- TAB 2: ISO 27001 GAP ANALYSIS ---
    gap_rows = []
    for idx, f in enumerate(findings, start=1):
        gap_rows.append({
            "Gap ID": f"GAP-{idx:02d}",
            "ISO 27001 Control": f["Control ID"],
            "Control Domain": f["Control Name"],
            "Assessment Requirement": f["Check"],
            "Compliance Status": f["Status"],
            "Technical Evidence": f["Evidence"],
            "Recommended Action Plan": "Maintain current control" if f["Status"] == "Compliant" else f["Remediation"]
        })
    df_gap = pd.DataFrame(gap_rows)

    # --- TAB 3: INFORMATION SECURITY POLICY TEMPLATE ---
    policy_rows = [
        ("Document Control", f"Policy Title: Web Application & Public Asset Security Policy | Scope: {hostname} | Effective Date: {scan_date} | Owner: Information Security / GRC"),
        ("1. Purpose", "Establish mandatory security, cryptographic, and privacy controls for public-facing web applications to protect confidentiality, integrity, and availability."),
        ("2. Transport & Cryptography (ISO A.8.24)", "All external web traffic must enforce HTTPS using TLS 1.2 or higher. HTTP requests must automatically redirect to HTTPS. Certificates must be renewed at least 30 days prior to expiration."),
        ("3. Browser & Application Hardening (ISO A.8.9 / A.8.28)", "Production web servers must enforce Strict-Transport-Security (HSTS), Content-Security-Policy (CSP), X-Frame-Options, and X-Content-Type-Options headers, and suppress detailed server version banners."),
        ("4. Session & Cookie Security (ISO A.8.5)", "All authentication and session cookies must be issued with the 'Secure', 'HttpOnly', and 'SameSite' attributes enabled."),
        ("5. Privacy & Regulatory Compliance (ISO A.5.34 / DPDP Act)", "Public websites collecting personal data must display an accessible Privacy Notice outlining data collection purposes, retention timelines, and user grievance redressal contacts."),
        ("6. Compliance & Continuous Review", "Automated GRC scans and gap assessments shall be conducted quarterly and after major deployments. Non-compliant findings must be logged in the Risk Register and remediated per SLA.")
    ]
    df_policy = pd.DataFrame(policy_rows, columns=["Policy Section", "Policy Statement"])

    # Write all three tabs to Excel
    with pd.ExcelWriter(output_file, engine="openpyxl") as writer:
        df_risks.to_excel(writer, sheet_name="1_Risk_Register", index=False)
        df_gap.to_excel(writer, sheet_name="2_ISO27001_Gap_Analysis", index=False)
        df_policy.to_excel(writer, sheet_name="3_Security_Policy", index=False)

    # Apply Formatting
    wb = load_workbook(output_file)
    header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True, size=11)
    thin_border = Border(
        left=Side(style="thin", color="D9D9D9"), right=Side(style="thin", color="D9D9D9"),
        top=Side(style="thin", color="D9D9D9"), bottom=Side(style="thin", color="D9D9D9")
    )
    badge_fills = {
        "Critical": PatternFill(start_color="FF9999", end_color="FF9999", fill_type="solid"),
        "High": PatternFill(start_color="FFCC99", end_color="FFCC99", fill_type="solid"),
        "Medium": PatternFill(start_color="FFFF99", end_color="FFFF99", fill_type="solid"),
        "Low": PatternFill(start_color="CCFFCC", end_color="CCFFCC", fill_type="solid"),
        "Non-Compliant": PatternFill(start_color="FF9999", end_color="FF9999", fill_type="solid"),
        "Partial": PatternFill(start_color="FFFF99", end_color="FFFF99", fill_type="solid"),
        "Compliant": PatternFill(start_color="CCFFCC", end_color="CCFFCC", fill_type="solid"),
    }

    for sheet_name in wb.sheetnames:
        ws = wb[sheet_name]
        ws.row_dimensions[1].height = 28
        for col_idx in range(1, ws.max_column + 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = thin_border

        for row_idx in range(2, ws.max_row + 1):
            ws.row_dimensions[row_idx].height = 45
            for col_idx in range(1, ws.max_column + 1):
                cell = ws.cell(row=row_idx, column=col_idx)
                cell.border = thin_border
                cell.alignment = Alignment(vertical="center", wrap_text=True)
                if str(cell.value) in badge_fills:
                    cell.fill = badge_fills[str(cell.value)]
                    cell.font = Font(bold=True)
                    cell.alignment = Alignment(horizontal="center", vertical="center")

        for col_idx in range(1, ws.max_column + 1):
            col_letter = get_column_letter(col_idx)
            ws.column_dimensions[col_letter].width = 65 if sheet_name == "3_Security_Policy" and col_idx == 2 else 26
        ws.freeze_panes = "A2"

    wb.save(output_file)
    print(f"[+] GRC Assessment Workbook saved to: {output_file}")


if __name__ == "__main__":
    site = input("Enter authorized website URL to audit (e.g., example.com): ")
    build_grc_workbook(site)