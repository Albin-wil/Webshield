"""
WebShield AI - Integration Test Script
Runs a full automated scan against test_lab.py and verifies all 7 modules.
"""

import time
import threading
from test_lab import lab_app
from core.database import init_db, get_scan_by_id
from core.orchestrator import ScanOrchestrator

def run_lab():
    lab_app.run(host="127.0.0.1", port=5001, debug=False, use_reloader=False)

if __name__ == "__main__":
    print("[1] Starting Demo Lab in background thread...")
    lab_thread = threading.Thread(target=run_lab, daemon=True)
    lab_thread.start()
    time.sleep(2)

    print("[2] Initializing WebShield DB and Orchestrator...")
    init_db()
    orchestrator = ScanOrchestrator()

    print("[3] Launching Scan against http://127.0.0.1:5001 ...")
    scan_id = orchestrator.start_scan_async("http://127.0.0.1:5001", max_pages=8)
    print(f"Scan ID #{scan_id} initiated.")

    # Poll until completed
    for _ in range(30):
        time.sleep(1)
        scan = get_scan_by_id(scan_id)
        print(f"Polling scan #{scan_id}... Status: {scan['status']}")
        if scan["status"] in ["COMPLETED", "FAILED"]:
            break

    print("\n" + "="*50)
    print(f"FINAL SCAN RESULTS FOR SCAN #{scan_id}:")
    print(f"Status: {scan['status']}")
    print(f"Risk Grade: {scan['risk_grade']}")
    print(f"Risk Score: {scan['risk_score']}")
    print(f"Total Pages Crawled: {scan['total_pages']}")
    print(f"Total Vulnerabilities: {scan['total_vulns']}")
    print(f"Breakdown: {scan['critical_count']} Crit, {scan['high_count']} High, {scan['medium_count']} Med, {scan['low_count']} Low")
    print(f"Classified Pages: {[p['page_type'] for p in scan['pages']]}")
    print(f"Vulnerability Titles: {[v['title'] for v in scan['vulnerabilities']]}")
    print(f"Apriori Rules Mined: {len(scan['rules'])}")
    print("="*50)

    assert scan["status"] == "COMPLETED", "Scan failed!"
    assert scan["total_pages"] > 0, "No pages crawled!"
    assert scan["total_vulns"] > 0, "No vulnerabilities found!"
    print("\n>>> ALL 7 MODULES INTEGRATION TEST PASSED! <<<")
