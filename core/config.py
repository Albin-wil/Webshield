"""
WebShield AI - System Configuration & Risk Definitions
Aligned with ICCS Engineering Project Specifications
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "webshield.db"
MODEL_PATH = DATA_DIR / "rf_page_classifier.joblib"

# Ensure data directory exists
os.makedirs(DATA_DIR, exist_ok=True)

# Risk Level Classification & Weights
SEVERITY_LEVELS = {
    "CRITICAL": {"score": 9.5, "color": "#ef4444", "badge": "bg-red-500/20 text-red-400 border-red-500/30"},
    "HIGH":     {"score": 7.5, "color": "#f97316", "badge": "bg-orange-500/20 text-orange-400 border-orange-500/30"},
    "MEDIUM":   {"score": 5.0, "color": "#eab308", "badge": "bg-yellow-500/20 text-yellow-400 border-yellow-500/30"},
    "LOW":      {"score": 2.5, "color": "#3b82f6", "badge": "bg-blue-500/20 text-blue-400 border-blue-500/30"},
    "INFO":     {"score": 0.0, "color": "#64748b", "badge": "bg-slate-500/20 text-slate-400 border-slate-500/30"},
}

# Supported Page Types (Classified by Random Forest)
PAGE_TYPES = [
    "Login",
    "Register",
    "Search",
    "Contact",
    "List",
    "Information"
]

# Page-Specific Test Prioritization (Reduces redundant HTTP requests)
PAGE_TEST_MAPPING = {
    "Login": [
        "sql_injection",
        "auth_security",
        "csrf_protection",
        "cookie_security",
        "security_headers",
        "info_disclosure"
    ],
    "Register": [
        "sql_injection",
        "csrf_protection",
        "reflected_xss",
        "cookie_security",
        "security_headers"
    ],
    "Search": [
        "reflected_xss",
        "sql_injection",
        "security_headers",
        "info_disclosure"
    ],
    "Contact": [
        "csrf_protection",
        "reflected_xss",
        "security_headers"
    ],
    "List": [
        "sql_injection",
        "security_headers",
        "info_disclosure"
    ],
    "Information": [
        "security_headers",
        "info_disclosure",
        "cookie_security"
    ]
}

# Historical Vulnerability Knowledge Base for Apriori Association Mining
HISTORICAL_VULN_DATASET = [
    ["Missing_CSRF_Token", "Cookie_Without_HttpOnly", "Cookie_Without_Secure"],
    ["Missing_Content_Security_Policy", "Reflected_XSS_Surface", "Missing_X_Frame_Options"],
    ["SQL_Injection_Error_Surface", "Verbose_Error_Disclosure", "Server_Banner_Disclosure"],
    ["Missing_HSTS", "Cookie_Without_Secure", "Missing_Content_Security_Policy"],
    ["Missing_X_Frame_Options", "Missing_Content_Security_Policy"],
    ["Missing_CSRF_Token", "Cookie_Without_SameSite", "Cookie_Without_HttpOnly"],
    ["Reflected_XSS_Surface", "Missing_Content_Security_Policy", "Missing_X_Content_Type_Options"],
    ["SQL_Injection_Error_Surface", "Missing_CSRF_Token"],
    ["Server_Banner_Disclosure", "Verbose_Error_Disclosure"],
    ["Cookie_Without_Secure", "Missing_HSTS", "Missing_Content_Security_Policy"],
    ["Missing_CSRF_Token", "Reflected_XSS_Surface", "Missing_Content_Security_Policy"],
    ["Cookie_Without_HttpOnly", "Cookie_Without_Secure", "Missing_HSTS"],
    ["Missing_X_Frame_Options", "Missing_Content_Security_Policy", "Cookie_Without_SameSite"],
    ["SQL_Injection_Error_Surface", "Verbose_Error_Disclosure"],
    ["Reflected_XSS_Surface", "Missing_Content_Security_Policy"],
]
