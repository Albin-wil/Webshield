"""
WebShield AI - Module 7: Flask Web Application & API
Centralized security assessment dashboard, live scan monitoring,
and reporting interface.
"""

import os
import logging
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash
from core.database import init_db, get_all_scans, get_scan_by_id, get_connection
from core.orchestrator import ScanOrchestrator
from core.config import SEVERITY_LEVELS

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("webshield.app")

app = Flask(__name__)
app.secret_key = "webshield-ai-secret-key-iccs-engineering"

# Initialize SQLite database on startup
init_db()

orchestrator = ScanOrchestrator()


@app.context_processor
def inject_severity():
    return dict(SEVERITY_LEVELS=SEVERITY_LEVELS)


@app.route("/")
def index():
    """Main Dashboard: Overview metrics, scan launcher, and recent scan list."""
    scans = get_all_scans()

    total_scans = len(scans)
    total_vulns = sum(s["total_vulns"] for s in scans)
    critical_vulns = sum(s["critical_count"] for s in scans)
    high_vulns = sum(s["high_count"] for s in scans)

    return render_template(
        "index.html",
        scans=scans[:8],  # Show recent 8
        total_scans=total_scans,
        total_vulns=total_vulns,
        critical_vulns=critical_vulns,
        high_vulns=high_vulns
    )


@app.route("/api/scan", methods=["POST"])
def launch_scan():
    """API endpoint to trigger a new security scan."""
    data = request.get_json(silent=True) or request.form
    target_url = data.get("target_url", "").strip()
    max_pages = int(data.get("max_pages", 12))

    if not target_url:
        return jsonify({"success": False, "error": "Target URL is required."}), 400

    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    scan_id = orchestrator.start_scan_async(target_url, max_pages=max_pages)

    if request.is_json:
        return jsonify({"success": True, "scan_id": scan_id, "status": "RUNNING"})
    return redirect(url_for("view_scan", scan_id=scan_id))


@app.route("/scan/<int:scan_id>")
def view_scan(scan_id):
    """Detailed view for a specific scan: classification, findings, apriori rules."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("Scan not found.", "error")
        return redirect(url_for("index"))

    return render_template("scan_detail.html", scan=scan)


@app.route("/api/scan/<int:scan_id>/status")
def get_scan_status(scan_id):
    """Polling endpoint for asynchronous live dashboard updates."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404

    return jsonify({
        "id": scan["id"],
        "status": scan["status"],
        "notes": scan.get("notes", ""),
        "total_pages": scan["total_pages"],
        "total_vulns": scan["total_vulns"],
        "critical_count": scan["critical_count"],
        "high_count": scan["high_count"],
        "medium_count": scan["medium_count"],
        "low_count": scan["low_count"],
        "info_count": scan["info_count"],
        "risk_score": scan["risk_score"],
        "risk_grade": scan["risk_grade"]
    })


@app.route("/scan/<int:scan_id>/report")
def export_report(scan_id):
    """Executive Audit Report generation ready for print/PDF export."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("Scan not found.", "error")
        return redirect(url_for("index"))

    return render_template("report_template.html", scan=scan)


import time
import psutil

START_TIME = time.time()


@app.route("/telemetry")
def telemetry():
    """Live System & Scan Tracking Dashboard."""
    scans = get_all_scans()
    uptime_sec = int(time.time() - START_TIME)
    uptime_str = f"{uptime_sec // 3600}h {(uptime_sec % 3600) // 60}m {uptime_sec % 60}s"

    cpu_usage = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory()

    active_scans = [s for s in scans if s["status"] in ["RUNNING", "CRAWLING", "CLASSIFYING", "TESTING"]]

    return render_template(
        "telemetry.html",
        uptime_str=uptime_str,
        cpu_usage=cpu_usage,
        mem_percent=mem.percent,
        mem_used_mb=round(mem.used / (1024 * 1024), 1),
        mem_total_mb=round(mem.total / (1024 * 1024), 1),
        scans=scans,
        active_count=len(active_scans),
        total_scans=len(scans)
    )


@app.route("/api/telemetry")
def api_telemetry():
    """JSON API for real-time tracking polling."""
    scans = get_all_scans()
    active_scans = [s for s in scans if s["status"] in ["RUNNING", "CRAWLING", "CLASSIFYING", "TESTING"]]
    mem = psutil.virtual_memory()

    return jsonify({
        "uptime_sec": int(time.time() - START_TIME),
        "cpu_percent": psutil.cpu_percent(interval=None),
        "mem_percent": mem.percent,
        "mem_used_mb": round(mem.used / (1024 * 1024), 1),
        "active_scans_count": len(active_scans),
        "total_scans_count": len(scans),
        "active_scans": active_scans
    })


@app.route("/history")
def history():
    """Historical scans audit log."""
    scans = get_all_scans()
    return render_template("history.html", scans=scans)


@app.route("/api/scan/<int:scan_id>", methods=["DELETE", "POST"])
def delete_scan(scan_id):
    """Deletes a scan record."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()
    if request.is_json:
        return jsonify({"success": True})
    return redirect(url_for("history"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "0.0.0.0")
    print("=" * 65)
    print(" WebShield AI - Intelligent Web Security Assessment Platform")
    print(" ICCS College of Engineering & Management - CSE Dept")
    print(f" Server running on: http://{host}:{port}")
    print("=" * 65)
    app.run(host=host, port=port, debug=False)

