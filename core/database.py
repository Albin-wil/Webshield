"""
WebShield AI - SQLite Data Store Management
Implements D1 (Page Store), D2 (Feature Store), D3 (Classification Store),
D4 (Vulnerability DB), and D5 (Scan Results Store) as defined in Slides 9 & 10.
"""

import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any
from core.config import DB_PATH

logger = logging.getLogger("webshield.database")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initializes the database schema for WebShield AI."""
    conn = get_connection()
    cursor = conn.cursor()

    # D5: Scan Results & Master Control Store
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING', -- PENDING, CRAWLING, CLASSIFYING, TESTING, COMPLETED, FAILED
        start_time TEXT NOT NULL,
        end_time TEXT,
        total_pages INTEGER DEFAULT 0,
        total_vulns INTEGER DEFAULT 0,
        critical_count INTEGER DEFAULT 0,
        high_count INTEGER DEFAULT 0,
        medium_count INTEGER DEFAULT 0,
        low_count INTEGER DEFAULT 0,
        info_count INTEGER DEFAULT 0,
        risk_score REAL DEFAULT 0.0,
        risk_grade TEXT DEFAULT 'A',
        notes TEXT
    )
    """)

    # D1, D2, D3: Crawled Pages, Features, and Classification Results
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS crawled_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        url TEXT NOT NULL,
        status_code INTEGER,
        title TEXT,
        page_type TEXT DEFAULT 'Unknown', -- Classified by Random Forest
        confidence REAL DEFAULT 0.0,
        forms_data TEXT,                   -- JSON of extracted forms (D1)
        features_data TEXT,                -- JSON of extracted features (D2)
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    )
    """)

    # D4: Vulnerability Database / Detected Vulnerabilities
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS vulnerabilities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        page_url TEXT NOT NULL,
        vuln_type TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,           -- CRITICAL, HIGH, MEDIUM, LOW, INFO
        cvss_score REAL DEFAULT 0.0,
        description TEXT NOT NULL,
        evidence TEXT,
        remediation TEXT NOT NULL,
        cwe TEXT,
        matched_rule TEXT,                -- If triggered or prioritized via Apriori
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    )
    """)

    # Apriori Association Rules Store
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS association_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        antecedent TEXT NOT NULL,
        consequent TEXT NOT NULL,
        support REAL NOT NULL,
        confidence REAL NOT NULL,
        lift REAL NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    )
    """)

    conn.commit()
    conn.close()
    logger.info("Database initialized successfully.")


# Database Helper Operations

def create_scan(target_url: str) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    now = datetime.now().isoformat()
    cursor.execute(
        "INSERT INTO scans (target_url, status, start_time) VALUES (?, 'RUNNING', ?)",
        (target_url, now)
    )
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return scan_id


def update_scan_status(scan_id: int, status: str, notes: Optional[str] = None):
    conn = get_connection()
    cursor = conn.cursor()
    if notes:
        cursor.execute("UPDATE scans SET status = ?, notes = ? WHERE id = ?", (status, notes, scan_id))
    else:
        cursor.execute("UPDATE scans SET status = ? WHERE id = ?", (status, scan_id))
    conn.commit()
    conn.close()


def complete_scan(scan_id: int, risk_score: float, risk_grade: str, counts: Dict[str, int], total_pages: int):
    conn = get_connection()
    cursor = conn.cursor()
    now = datetime.now().isoformat()
    total_vulns = sum(counts.values())
    cursor.execute("""
        UPDATE scans SET
            status = 'COMPLETED',
            end_time = ?,
            total_pages = ?,
            total_vulns = ?,
            critical_count = ?,
            high_count = ?,
            medium_count = ?,
            low_count = ?,
            info_count = ?,
            risk_score = ?,
            risk_grade = ?
        WHERE id = ?
    """, (
        now,
        total_pages,
        total_vulns,
        counts.get("CRITICAL", 0),
        counts.get("HIGH", 0),
        counts.get("MEDIUM", 0),
        counts.get("LOW", 0),
        counts.get("INFO", 0),
        risk_score,
        risk_grade,
        scan_id
    ))
    conn.commit()
    conn.close()


def add_crawled_page(scan_id: int, url: str, status_code: int, title: str,
                     page_type: str, confidence: float, forms: List[Dict], features: Dict) -> int:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO crawled_pages (scan_id, url, status_code, title, page_type, confidence, forms_data, features_data)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_id,
        url,
        status_code,
        title,
        page_type,
        confidence,
        json.dumps(forms),
        json.dumps(features)
    ))
    page_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return page_id


def add_vulnerability(scan_id: int, page_url: str, vuln_type: str, title: str,
                      severity: str, cvss_score: float, description: str,
                      evidence: str, remediation: str, cwe: str = "", matched_rule: str = ""):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO vulnerabilities (
            scan_id, page_url, vuln_type, title, severity, cvss_score, description, evidence, remediation, cwe, matched_rule
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_id, page_url, vuln_type, title, severity, cvss_score, description, evidence, remediation, cwe, matched_rule
    ))
    conn.commit()
    conn.close()


def add_association_rule(scan_id: int, antecedent: str, consequent: str, support: float, confidence: float, lift: float):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO association_rules (scan_id, antecedent, consequent, support, confidence, lift)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (scan_id, antecedent, consequent, support, confidence, lift))
    conn.commit()
    conn.close()


def get_all_scans() -> List[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC")
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_scan_by_id(scan_id: int) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return None
    scan = dict(row)

    cursor.execute("SELECT * FROM crawled_pages WHERE scan_id = ?", (scan_id,))
    scan["pages"] = [dict(r) for r in cursor.fetchall()]

    cursor.execute("SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY cvss_score DESC", (scan_id,))
    scan["vulnerabilities"] = [dict(r) for r in cursor.fetchall()]

    cursor.execute("SELECT * FROM association_rules WHERE scan_id = ? ORDER BY confidence DESC", (scan_id,))
    scan["rules"] = [dict(r) for r in cursor.fetchall()]

    conn.close()
    return scan
