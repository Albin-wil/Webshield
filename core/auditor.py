"""
WebShield AI - Module 4: Dynamic Vulnerability Assessment Engine
Executes safe, non-destructive security audits:
- HTTP Security Headers Verification
- Cookie Security Flags (HttpOnly, Secure, SameSite)
- Form Anti-CSRF Token Checks
- Safe Reflected Input Auditing (Canary Token Heuristics)
- SQL Syntax Error Detection (Regex Heuristics)
- Server & Technology Information Disclosure
"""

import re
import logging
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Any, Optional
import requests
from bs4 import BeautifulSoup

logger = logging.getLogger("webshield.auditor")

# Known SQL Error Signatures for passive heuristic identification
SQL_ERROR_PATTERNS = [
    (r"you have an error in your sql syntax", "MySQL Error Signature", "CWE-89"),
    (r"warning: mysql_", "PHP MySQL Function Error", "CWE-89"),
    (r"unrecognized token:", "SQLite Syntax Error", "CWE-89"),
    (r"operationalerror: near", "Python SQLite Operational Error", "CWE-89"),
    (r"sqlite3::sqlexception", "SQLite Exception", "CWE-89"),
    (r"syntax error at or near", "PostgreSQL Syntax Error", "CWE-89"),
    (r"unterminated quoted string at or near", "PostgreSQL Unterminated String", "CWE-89"),
    (r"unclosed quotation mark before the character string", "MSSQL Unclosed Quote Error", "CWE-89"),
    (r"microsoft ole db provider for sql server", "MSSQL Driver Error", "CWE-89"),
    (r"ora-00933: sql command not properly ended", "Oracle SQL Error", "CWE-89"),
    (r"ora-01756: quoted string not properly terminated", "Oracle Unterminated Quote", "CWE-89"),
]

# Common CSRF Token parameter names
CSRF_TOKEN_PATTERNS = [
    r"csrf", r"xsrf", r"_token", r"token", r"authenticity_token",
    r"anticsrf", r"nonce", r"__requestverificationtoken"
]


class VulnerabilityAuditor:
    def __init__(self, session: Optional[requests.Session] = None):
        self.session = session or requests.Session()
        self.session.headers.update({
            "User-Agent": "WebShield-AI-Security-Auditor/1.0"
        })
        # Set to track audited forms across all pages to prevent duplicate tests & alerts
        self.audited_forms: Set[str] = set()

    def audit_security_headers(self, page_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Audits essential HTTP defense-in-depth headers."""
        findings = []
        headers = {k.lower(): v for k, v in page_data.get("headers", {}).items()}
        url = page_data["url"]
        is_https = url.lower().startswith("https://")

        # 1. HSTS (Strict-Transport-Security)
        if is_https and "strict-transport-security" not in headers:
            findings.append({
                "page_url": url,
                "vuln_type": "Missing_HSTS",
                "title": "Missing HTTP Strict Transport Security (HSTS)",
                "severity": "MEDIUM",
                "cvss_score": 5.4,
                "cwe": "CWE-319",
                "description": "The web server does not enforce HTTPS connections via HSTS headers, leaving users vulnerable to SSL-stripping and Man-in-the-Middle (MitM) downgrade attacks.",
                "evidence": "Strict-Transport-Security header is absent in HTTP response.",
                "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to your web server response headers."
            })

        # 2. Content-Security-Policy (CSP)
        if "content-security-policy" not in headers:
            findings.append({
                "page_url": url,
                "vuln_type": "Missing_Content_Security_Policy",
                "title": "Missing Content Security Policy (CSP)",
                "severity": "MEDIUM",
                "cvss_score": 6.1,
                "cwe": "CWE-693",
                "description": "Content Security Policy (CSP) restricts the resources (scripts, images, stylesheets) that the browser is allowed to load. Without CSP, the application is at greater risk of Cross-Site Scripting (XSS) and data injection.",
                "evidence": "Content-Security-Policy header is absent.",
                "remediation": "Define a strict Content-Security-Policy header specifying trusted script and resource sources (e.g. default-src 'self')."
            })

        # 3. X-Frame-Options (Clickjacking Protection)
        if "x-frame-options" not in headers and "content-security-policy" not in headers:
            findings.append({
                "page_url": url,
                "vuln_type": "Missing_X_Frame_Options",
                "title": "Missing Clickjacking Defense (X-Frame-Options)",
                "severity": "MEDIUM",
                "cvss_score": 4.7,
                "cwe": "CWE-1021",
                "description": "The page does not declare X-Frame-Options or frame-ancestors CSP directive, allowing malicious sites to embed this page in a hidden iframe for Clickjacking attacks.",
                "evidence": "X-Frame-Options header not returned by server.",
                "remediation": "Configure 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' in web server response headers."
            })

        # 4. X-Content-Type-Options (MIME-Sniffing)
        if headers.get("x-content-type-options", "").lower() != "nosniff":
            findings.append({
                "page_url": url,
                "vuln_type": "Missing_X_Content_Type_Options",
                "title": "Missing MIME-Sniffing Defense (X-Content-Type-Options)",
                "severity": "LOW",
                "cvss_score": 3.1,
                "cwe": "CWE-79",
                "description": "Browsers may attempt to sniff the MIME type of a response rather than honoring the declared Content-Type, potentially executing untrusted uploads as executable scripts.",
                "evidence": f"X-Content-Type-Options is '{headers.get('x-content-type-options', 'Absent')}'. Expected 'nosniff'.",
                "remediation": "Set header 'X-Content-Type-Options: nosniff' on all HTTP responses."
            })

        # 5. Information Disclosure (Server & Technology Headers)
        if "server" in headers and re.search(r"\d", headers["server"]):
            findings.append({
                "page_url": url,
                "vuln_type": "Server_Banner_Disclosure",
                "title": "Detailed Web Server Banner Disclosure",
                "severity": "LOW",
                "cvss_score": 2.6,
                "cwe": "CWE-200",
                "description": "The web server reveals its exact software version in the Server header, facilitating automated recon for known CVE vulnerabilities.",
                "evidence": f"Server: {headers['server']}",
                "remediation": "Disable detailed server tokens in server configuration (e.g., ServerTokens Prod in Apache, server_tokens off in Nginx)."
            })

        if "x-powered-by" in headers:
            findings.append({
                "page_url": url,
                "vuln_type": "Technology_Leakage_X_Powered_By",
                "title": "Technology Disclosure via X-Powered-By Header",
                "severity": "LOW",
                "cvss_score": 2.6,
                "cwe": "CWE-200",
                "description": "The backend programming framework or runtime version is explicitly revealed in the X-Powered-By header.",
                "evidence": f"X-Powered-By: {headers['x-powered-by']}",
                "remediation": "Remove the X-Powered-By header in your application framework settings."
            })

        return findings

    def audit_cookies(self, page_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Audits cookie security flags."""
        findings = []
        url = page_data["url"]
        is_https = url.lower().startswith("https://")

        for cookie in page_data.get("cookies", []):
            name = cookie.get("name", "cookie")

            # Check HttpOnly
            if not cookie.get("has_httponly", False):
                findings.append({
                    "page_url": url,
                    "vuln_type": "Cookie_Without_HttpOnly",
                    "title": f"Cookie '{name}' Missing HttpOnly Flag",
                    "severity": "HIGH" if "session" in name.lower() or "auth" in name.lower() else "MEDIUM",
                    "cvss_score": 6.5 if "session" in name.lower() else 4.3,
                    "cwe": "CWE-1004",
                    "description": f"The cookie '{name}' is accessible via client-side JavaScript (document.cookie). If an XSS vulnerability exists on the application, attackers can steal this cookie directly.",
                    "evidence": f"Cookie attributes: Secure={cookie.get('secure')}, HttpOnly=False",
                    "remediation": f"Set the 'HttpOnly' flag when creating the '{name}' cookie on the server."
                })

            # Check Secure flag
            if is_https and not cookie.get("secure", False):
                findings.append({
                    "page_url": url,
                    "vuln_type": "Cookie_Without_Secure",
                    "title": f"Cookie '{name}' Missing Secure Flag over HTTPS",
                    "severity": "MEDIUM",
                    "cvss_score": 5.0,
                    "cwe": "CWE-614",
                    "description": f"The cookie '{name}' lacks the Secure attribute and may be transmitted in cleartext if the user requests an HTTP resource.",
                    "evidence": f"Cookie '{name}' Secure flag is False on HTTPS origin.",
                    "remediation": f"Set the 'Secure' attribute for cookie '{name}' so it is only transmitted across TLS/HTTPS connections."
                })

            # Check SameSite flag
            samesite = str(cookie.get("samesite", "")).lower()
            if samesite in ["none", "", "none;"] and not cookie.get("secure", False):
                findings.append({
                    "page_url": url,
                    "vuln_type": "Cookie_Without_SameSite",
                    "title": f"Cookie '{name}' Missing SameSite Attribute",
                    "severity": "LOW",
                    "cvss_score": 3.7,
                    "cwe": "CWE-1275",
                    "description": f"The cookie '{name}' does not specify SameSite=Lax or SameSite=Strict, permitting the browser to include it in cross-site requests.",
                    "evidence": f"SameSite attribute is '{cookie.get('samesite', 'None')}'",
                    "remediation": f"Configure SameSite=Lax or SameSite=Strict on the '{name}' cookie."
                })

        return findings

    def audit_csrf_protection(self, page_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Audits forms for CSRF protection token absence."""
        findings = []
        url = page_data["url"]

        for form in page_data.get("forms", []):
            method = form.get("method", "GET").upper()
            action = form.get("action", url)
            inputs = form.get("inputs", [])

            # CSRF is relevant for state-changing HTTP methods
            if method in ["POST", "PUT", "DELETE"]:
                form_sig = f"csrf|{action}|{method}|{','.join(sorted([i.get('name', '') for i in inputs]))}"
                if form_sig in self.audited_forms:
                    continue
                self.audited_forms.add(form_sig)

                has_csrf = False
                for inp in inputs:
                    inp_name = inp.get("name", "").lower()
                    if any(re.search(pat, inp_name) for pat in CSRF_TOKEN_PATTERNS):
                        has_csrf = True
                        break

                if not has_csrf:
                    findings.append({
                        "page_url": action,
                        "discovered_on": url,
                        "param": "form_csrf",
                        "vuln_type": "Missing_CSRF_Token",
                        "title": "Form Missing Cross-Site Request Forgery (CSRF) Token",
                        "severity": "HIGH",
                        "cvss_score": 7.5,
                        "cwe": "CWE-352",
                        "description": f"A state-changing {method} form submitting to '{action}' does not contain an anti-CSRF token or synchronized nonce. Attackers can forge unauthorized transactions on behalf of authenticated users.",
                        "evidence": f"Form method={method}, action={action}, input parameters: {[i.get('name') for i in inputs]}; No CSRF token detected.",
                        "remediation": "Implement an anti-CSRF token system (e.g. Flask-WTF, Django CSRF middleware, or Synchronizer Token Pattern) validating unique per-session nonces."
                    })

        return findings

    def audit_reflected_canary(self, page_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Safe heuristic audit: Submits a harmless benign alphanumeric canary token
        to determine if user-controlled input reflects unsanitized into the HTML response.
        """
        findings = []
        url = page_data["url"]
        forms = page_data.get("forms", [])

        canary_token = "webshield_probe_ch77"

        for form in forms:
            action = form.get("action", url)
            method = form.get("method", "GET").upper()
            inputs = form.get("inputs", [])

            form_sig = f"xss|{action}|{method}|{','.join(sorted([i.get('name', '') for i in inputs]))}"
            if form_sig in self.audited_forms:
                continue
            self.audited_forms.add(form_sig)

            for target_inp in inputs:
                input_name = target_inp.get("name")
                input_type = target_inp.get("type", "text")

                # Audit text and search fields
                if input_type in ["text", "search", "textarea"] and input_name:
                    payload_data = {}
                    for inp in inputs:
                        name = inp.get("name")
                        if name == input_name:
                            payload_data[name] = canary_token
                        else:
                            payload_data[name] = inp.get("value", "test")

                    try:
                        if method == "POST":
                            resp = self.session.post(action, data=payload_data, timeout=5, verify=False)
                        else:
                            resp = self.session.get(action, params=payload_data, timeout=5, verify=False)

                        # Check if canary reflected directly in body
                        if canary_token in resp.text:
                            # Extract context snippet around canary
                            idx = resp.text.find(canary_token)
                            snippet = resp.text[max(0, idx - 40): min(len(resp.text), idx + 60)].replace("\n", " ")

                            findings.append({
                                "page_url": action,
                                "discovered_on": url,
                                "param": input_name,
                                "vuln_type": "Reflected_XSS_Surface",
                                "title": f"Reflected Input Surface Detected in '{input_name}'",
                                "severity": "HIGH",
                                "cvss_score": 7.2,
                                "cwe": "CWE-79",
                                "description": f"The parameter '{input_name}' on '{action}' reflects user-supplied input directly into the HTML response. If contextual sanitization or HTML encoding is missing, this parameter is susceptible to Cross-Site Scripting (XSS).",
                                "evidence": f"Probe value '{canary_token}' reflected in response snippet: ...{snippet}...",
                                "remediation": "Apply contextual output encoding (e.g. htmlspecialchars() or templating auto-escaping) and implement a robust Content-Security-Policy."
                            })
                            break  # Found reflection on this form, avoid duplicate alerts
                    except requests.RequestException:
                        pass

        return findings

    def audit_sql_syntax_heuristics(self, page_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Safe heuristic audit: Tests boundary characters (') to inspect if the backend
        returns verbose database syntax errors instead of gracefully handling input.
        """
        findings = []
        url = page_data["url"]
        forms = page_data.get("forms", [])

        test_boundary = "'"

        for form in forms:
            action = form.get("action", url)
            method = form.get("method", "GET").upper()
            inputs = form.get("inputs", [])

            form_sig = f"sqli|{action}|{method}|{','.join(sorted([i.get('name', '') for i in inputs]))}"
            if form_sig in self.audited_forms:
                continue
            self.audited_forms.add(form_sig)

            for target_inp in inputs:
                input_name = target_inp.get("name")
                input_type = target_inp.get("type", "text")

                if input_type in ["text", "search", "password"] and input_name:
                    payload_data = {}
                    for inp in inputs:
                        name = inp.get("name")
                        payload_data[name] = test_boundary if name == input_name else "1"

                    try:
                        if method == "POST":
                            resp = self.session.post(action, data=payload_data, timeout=5, verify=False)
                        else:
                            resp = self.session.get(action, params=payload_data, timeout=5, verify=False)

                        body_lower = resp.text.lower()
                        for pattern, db_desc, cwe in SQL_ERROR_PATTERNS:
                            match = re.search(pattern, body_lower)
                            if match:
                                match_snippet = match.group(0)
                                findings.append({
                                    "page_url": url,
                                    "vuln_type": "SQL_Injection_Error_Surface",
                                    "title": f"SQL Syntax Error Signature Disclosed in '{input_name}'",
                                    "severity": "CRITICAL",
                                    "cvss_score": 9.2,
                                    "cwe": cwe,
                                    "description": f"Submitting boundary characters to '{input_name}' triggered an unhandled database error message ({db_desc}). This indicates raw, unparameterized SQL query concatenation vulnerable to SQL Injection.",
                                    "evidence": f"Detected DB Error Pattern: '{match_snippet}' triggered by boundary probe in parameter '{input_name}'.",
                                    "remediation": "Use parameterized queries (Prepared Statements or ORM models like SQLAlchemy/Hibernate) and disable verbose database error disclosure in production."
                                })
                                return findings  # Stop further checks on this form once confirmed
                    except requests.RequestException:
                        pass

        return findings

    def run_targeted_audit(self, page_data: Dict[str, Any], page_type: str, test_priority: List[str]) -> List[Dict[str, Any]]:
        """
        Executes selected dynamic tests based on Random Forest page classification
        and Apriori prioritization.
        """
        all_findings = []

        # Always check security headers and cookies
        all_findings.extend(self.audit_security_headers(page_data))
        all_findings.extend(self.audit_cookies(page_data))

        # Targeted checks based on priority list
        if "csrf_protection" in test_priority:
            all_findings.extend(self.audit_csrf_protection(page_data))

        if "reflected_xss" in test_priority:
            all_findings.extend(self.audit_reflected_canary(page_data))

        if "sql_injection" in test_priority:
            all_findings.extend(self.audit_sql_syntax_heuristics(page_data))

        return all_findings
