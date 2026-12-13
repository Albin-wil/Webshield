"""
WebShield AI - Module 2: Feature Extraction Module
Parses HTML structure and extracts numerical/semantic features to feed the
Random Forest Page Classification Module.
"""

import re
from typing import Dict, List, Any
from bs4 import BeautifulSoup

FEATURE_NAMES = [
    "num_forms",
    "num_inputs",
    "num_password_inputs",
    "num_email_inputs",
    "num_text_inputs",
    "num_textareas",
    "num_buttons",
    "has_password",
    "has_login_keywords",
    "has_register_keywords",
    "has_search_keywords",
    "has_contact_keywords",
    "has_list_keywords",
    "num_tables",
    "num_links",
    "text_length_norm"
]


class FeatureExtractor:
    @staticmethod
    def extract_from_page(url: str, html_text: str, soup: BeautifulSoup) -> Dict[str, Any]:
        """
        Extracts a structured feature vector from the crawled HTML page.
        """
        if not html_text or not soup:
            return {feat: 0.0 for feat in FEATURE_NAMES}

        lower_html = html_text.lower()
        lower_url = url.lower()
        body_text = soup.get_text(separator=" ", strip=True).lower()

        # Input counts
        forms = soup.find_all("form")
        inputs = soup.find_all("input")
        textareas = soup.find_all("textarea")
        buttons = soup.find_all(["button", "input"])

        num_forms = len(forms)
        num_inputs = len(inputs)
        num_textareas = len(textareas)

        num_password_inputs = sum(1 for inp in inputs if inp.get("type", "").lower() == "password")
        num_email_inputs = sum(1 for inp in inputs if inp.get("type", "").lower() == "email" or "email" in inp.get("name", "").lower())
        num_text_inputs = sum(1 for inp in inputs if inp.get("type", "").lower() in ["text", "search", ""])

        num_buttons = sum(
            1 for b in buttons
            if b.name == "button" or b.get("type", "").lower() in ["submit", "button"]
        )

        has_password = 1.0 if num_password_inputs > 0 else 0.0

        # Semantic keywords analysis in page text, form actions, and URL
        title_text = soup.title.string.lower() if (soup.title and soup.title.string) else ""
        combined_text = f"{lower_url} {title_text} {lower_html[:1500]} {body_text[:2000]}"

        has_login_keywords = 1.0 if any(
            kw in combined_text for kw in ["login", "sign in", "signin", "log-in", "user auth", "username", "remember me"]
        ) else 0.0

        has_register_keywords = 1.0 if any(
            kw in combined_text for kw in ["register", "sign up", "signup", "create account", "new user", "confirm password"]
        ) else 0.0

        has_search_keywords = 1.0 if any(
            kw in combined_text for kw in ["search", "query", "find", "search query", "filter results", "q="]
        ) else 0.0

        # Require explicit contact phrase, or /contact, /support in URL, and preferably textarea/message field
        is_contact_url = any(u in lower_url for u in ["/contact", "/support", "/feedback", "/help/contact"])
        has_contact_phrase = any(kw in body_text[:1500] for kw in ["contact us", "get in touch", "send us a message", "customer support inquiry"])
        has_contact_keywords = 1.0 if (is_contact_url or (has_contact_phrase and num_textareas > 0)) else 0.0

        has_list_keywords = 1.0 if any(
            kw in combined_text for kw in ["products", "catalog", "directory", "items", "pricing", "plans", "templates", "table", "all posts", "records", "features"]
        ) else 0.0

        num_tables = len(soup.find_all(["table", "ul", "ol"]))
        num_links = len(soup.find_all("a"))
        text_length_norm = min(len(body_text) / 2000.0, 10.0)  # Normalized text length

        features = {
            "num_forms": float(num_forms),
            "num_inputs": float(num_inputs),
            "num_password_inputs": float(num_password_inputs),
            "num_email_inputs": float(num_email_inputs),
            "num_text_inputs": float(num_text_inputs),
            "num_textareas": float(num_textareas),
            "num_buttons": float(num_buttons),
            "has_password": has_password,
            "has_login_keywords": has_login_keywords,
            "has_register_keywords": has_register_keywords,
            "has_search_keywords": has_search_keywords,
            "has_contact_keywords": has_contact_keywords,
            "has_list_keywords": has_list_keywords,
            "num_tables": float(num_tables),
            "num_links": float(num_links),
            "text_length_norm": round(text_length_norm, 2)
        }

        return features

    @staticmethod
    def features_to_vector(features: Dict[str, Any]) -> List[float]:
        """Converts feature dict to aligned ordered numerical vector."""
        return [float(features.get(name, 0.0)) for name in FEATURE_NAMES]
