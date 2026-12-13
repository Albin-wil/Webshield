"""
WebShield AI - Module 1: Web Crawling Engine
Discovers internal URLs, forms, inputs, and links within authorized scope.
"""

import re
import logging
from urllib.parse import urljoin, urlparse, urldefrag
from typing import Dict, List, Set, Optional, Tuple
import requests
from bs4 import BeautifulSoup

logger = logging.getLogger("webshield.crawler")


class WebCrawler:
    def __init__(self, target_url: str, max_pages: int = 15, timeout: int = 6):
        self.target_url = target_url.strip()
        parsed = urlparse(self.target_url)
        if not parsed.scheme:
            self.target_url = "http://" + self.target_url
            parsed = urlparse(self.target_url)

        self.base_domain = parsed.netloc
        self.scheme = parsed.scheme
        self.max_pages = max_pages
        self.timeout = timeout
        self.visited_urls: Set[str] = set()
        self.crawled_results: List[Dict] = []
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebShield-AI-Security-Auditor/1.0 (+http://webshield.local/audit-bot)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        })

    def is_same_domain(self, url: str) -> bool:
        """Ensures crawling stays strictly within the authorized target domain."""
        try:
            parsed = urlparse(url)
            return parsed.netloc == self.base_domain or parsed.netloc.endswith("." + self.base_domain)
        except Exception:
            return False

    def clean_url(self, url: str) -> str:
        """Removes fragment identifiers and normalizes trailing slashes."""
        defragged, _ = urldefrag(url)
        return defragged.strip()

    def extract_forms(self, soup: BeautifulSoup, page_url: str) -> List[Dict]:
        """Extracts all HTML forms and their input parameters from the page."""
        forms = []
        for form_idx, form in enumerate(soup.find_all("form")):
            action = form.get("action") or page_url
            resolved_action = urljoin(page_url, action)
            method = (form.get("method") or "GET").upper()

            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                input_name = inp.get("name")
                if not input_name:
                    continue
                input_type = (inp.get("type") or "text").lower() if inp.name == "input" else inp.name
                input_value = inp.get("value") or ""
                inputs.append({
                    "name": input_name,
                    "type": input_type,
                    "value": input_value,
                    "required": inp.has_attr("required")
                })

            forms.append({
                "form_index": form_idx,
                "action": resolved_action,
                "method": method,
                "inputs": inputs,
                "input_count": len(inputs)
            })
        return forms

    def crawl(self) -> List[Dict]:
        """
        Crawls pages starting from target_url using Breadth-First Search (BFS).
        Returns a list of crawled page records with HTML, forms, and headers.
        """
        queue: List[Tuple[str, int]] = [(self.target_url, 0)]
        self.visited_urls.add(self.clean_url(self.target_url))

        logger.info(f"Starting crawl on: {self.target_url} (Max pages: {self.max_pages})")

        while queue and len(self.crawled_results) < self.max_pages:
            current_url, depth = queue.pop(0)

            try:
                response = self.session.get(
                    current_url,
                    timeout=self.timeout,
                    allow_redirects=True,
                    verify=False  # Allow local test certs / HTTP labs
                )

                content_type = response.headers.get("Content-Type", "")
                if "text/html" not in content_type and "application/xhtml" not in content_type:
                    continue

                html_text = response.text
                soup = BeautifulSoup(html_text, "html.parser")
                title = soup.title.string.strip() if (soup.title and soup.title.string) else "Untitled Page"

                forms = self.extract_forms(soup, response.url)

                # Store page record
                page_data = {
                    "url": response.url,
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "cookies": [
                        {
                            "name": c.name,
                            "value": c.value,
                            "domain": c.domain,
                            "path": c.path,
                            "secure": c.secure,
                            "has_httponly": "httponly" in [k.lower() for k in c._rest.keys()] if hasattr(c, '_rest') else False,
                            "samesite": c._rest.get("SameSite", "None") if hasattr(c, '_rest') else "None"
                        }
                        for c in response.cookies
                    ],
                    "title": title,
                    "html": html_text,
                    "soup": soup,
                    "forms": forms,
                    "links": []
                }

                # Discover new links
                links_found = []
                for a_tag in soup.find_all("a", href=True):
                    href = a_tag["href"].strip()
                    if href.startswith(("javascript:", "mailto:", "tel:", "#")):
                        continue
                    full_link = self.clean_url(urljoin(response.url, href))
                    if self.is_same_domain(full_link):
                        links_found.append(full_link)
                        if full_link not in self.visited_urls and len(self.visited_urls) < self.max_pages * 2:
                            self.visited_urls.add(full_link)
                            queue.append((full_link, depth + 1))

                page_data["links"] = links_found
                self.crawled_results.append(page_data)
                logger.info(f"Crawled: {response.url} ({response.status_code}) - {len(forms)} forms found")

            except requests.RequestException as e:
                logger.warning(f"Failed to crawl {current_url}: {e}")
                # Record the failed attempt with minimal info if it's the root URL
                if len(self.crawled_results) == 0 and current_url == self.target_url:
                    self.crawled_results.append({
                        "url": current_url,
                        "status_code": 0,
                        "headers": {},
                        "cookies": [],
                        "title": "Connection Failed",
                        "html": "",
                        "soup": BeautifulSoup("", "html.parser"),
                        "forms": [],
                        "links": [],
                        "error": str(e)
                    })

        return self.crawled_results
