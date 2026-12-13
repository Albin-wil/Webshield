"""
WebShield AI - Module 6: Prioritized Scan Orchestrator
Coordinates the end-to-end 7-step scanning lifecycle:
Crawl -> Feature Extraction -> Random Forest Classification -> Targeted Dynamic Audit ->
Apriori Association Mining -> Prioritized Re-testing -> Report Compilation.
"""

import threading
import logging
from typing import Dict, List, Set, Any
from core.config import PAGE_TEST_MAPPING, SEVERITY_LEVELS
from core.database import (
    create_scan, update_scan_status, complete_scan,
    add_crawled_page, add_vulnerability, add_association_rule
)
from core.crawler import WebCrawler
from core.features import FeatureExtractor
from core.classifier import PageClassifier
from core.auditor import VulnerabilityAuditor
from core.apriori_engine import AprioriEngine

logger = logging.getLogger("webshield.orchestrator")


class ScanOrchestrator:
    def __init__(self):
        self.classifier = PageClassifier()
        self.apriori = AprioriEngine()

    def start_scan_async(self, target_url: str, max_pages: int = 15) -> int:
        """Launches scan in a background daemon thread and returns scan_id immediately."""
        scan_id = create_scan(target_url)
        thread = threading.Thread(
            target=self._run_scan_pipeline,
            args=(scan_id, target_url, max_pages),
            daemon=True
        )
        thread.start()
        return scan_id

    def _run_scan_pipeline(self, scan_id: int, target_url: str, max_pages: int):
        logger.info(f"Starting Scan #{scan_id} on {target_url}")
        try:
            # 1.0 Web Crawling Module
            update_scan_status(scan_id, "CRAWLING", "Crawling pages, forms, and endpoints...")
            crawler = WebCrawler(target_url, max_pages=max_pages)
            crawled_pages = crawler.crawl()

            if not crawled_pages or (len(crawled_pages) == 1 and crawled_pages[0].get("status_code") == 0):
                error_msg = crawled_pages[0].get("error", "Unable to establish connection to target URL.") if crawled_pages else "No HTML pages found."
                update_scan_status(scan_id, "FAILED", f"Crawling failed: {error_msg}")
                return

            update_scan_status(scan_id, "CLASSIFYING", f"Crawled {len(crawled_pages)} pages. Classifying page types...")

            auditor = VulnerabilityAuditor(session=crawler.session)
            detected_vuln_types: List[str] = []
            all_findings: List[Dict[str, Any]] = []
            processed_vuln_keys: Set[str] = set()

            # Process each crawled page
            for page in crawled_pages:
                url = page["url"]
                html = page.get("html", "")
                soup = page.get("soup")

                # 2.0 Feature Extraction Module
                features = FeatureExtractor.extract_from_page(url, html, soup)

                # 3.0 Page Classification Module (Random Forest)
                page_type, confidence = self.classifier.predict(features)

                # Store page in database (D1, D2, D3)
                page_id = add_crawled_page(
                    scan_id=scan_id,
                    url=url,
                    status_code=page.get("status_code", 200),
                    title=page.get("title", "Untitled"),
                    page_type=page_type,
                    confidence=confidence,
                    forms=page.get("forms", []),
                    features=features
                )

                # Determine Base Test Priority for Page Type
                test_priority = list(PAGE_TEST_MAPPING.get(page_type, PAGE_TEST_MAPPING["Information"]))

                # 5.0 Apriori Association Enhancement (Slide 8 & 9)
                if detected_vuln_types:
                    extra_priorities, matched_rules = self.apriori.get_related_priorities(detected_vuln_types)
                    for test in extra_priorities:
                        if test not in test_priority:
                            test_priority.insert(0, test)  # Elevate priority of related vulnerability tests

                # 4.0 Dynamic Vulnerability Testing Module
                findings = auditor.run_targeted_audit(page, page_type, test_priority)

                for finding in findings:
                    # Prevent duplicate findings across the scan for the same endpoint & parameter
                    param_suffix = f":{finding.get('param', '')}"
                    key = f"{finding['page_url']}:{finding['vuln_type']}{param_suffix}"
                    if key not in processed_vuln_keys:
                        processed_vuln_keys.add(key)
                        all_findings.append(finding)
                        detected_vuln_types.append(finding["vuln_type"])

                        # Save finding to D4 Vulnerability Database
                        add_vulnerability(
                            scan_id=scan_id,
                            page_url=finding["page_url"],
                            vuln_type=finding["vuln_type"],
                            title=finding["title"],
                            severity=finding["severity"],
                            cvss_score=finding["cvss_score"],
                            description=finding["description"],
                            evidence=finding.get("evidence", ""),
                            remediation=finding["remediation"],
                            cwe=finding.get("cwe", "")
                        )

            # 5.0 Apriori Analysis Summary: Mine and save rules discovered for this scan
            _, final_rules = self.apriori.get_related_priorities(detected_vuln_types)
            for rule in final_rules:
                add_association_rule(
                    scan_id=scan_id,
                    antecedent=rule["antecedent"],
                    consequent=rule["consequent"],
                    support=rule["support"],
                    confidence=rule["confidence"],
                    lift=rule["lift"]
                )

            # Calculate Risk Scores & Severity Breakdown
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            raw_risk = 0.0

            for f in all_findings:
                sev = f["severity"]
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
                raw_risk += SEVERITY_LEVELS.get(sev, {}).get("score", 1.0)

            # Determine Risk Grade (A to F)
            if severity_counts["CRITICAL"] > 0:
                grade = "F" if severity_counts["CRITICAL"] >= 2 else "D"
            elif severity_counts["HIGH"] > 2:
                grade = "C"
            elif severity_counts["HIGH"] > 0:
                grade = "B"
            elif severity_counts["MEDIUM"] > 2:
                grade = "B"
            else:
                grade = "A"

            # 6.0 & 7.0 Complete scan and make report ready
            complete_scan(
                scan_id=scan_id,
                risk_score=round(raw_risk, 1),
                risk_grade=grade,
                counts=severity_counts,
                total_pages=len(crawled_pages)
            )
            logger.info(f"Scan #{scan_id} completed successfully. Risk Grade: {grade}, Found {len(all_findings)} issues.")

        except Exception as e:
            logger.exception(f"Unexpected error in Scan #{scan_id}: {e}")
            update_scan_status(scan_id, "FAILED", f"Internal scanner error: {str(e)}")
