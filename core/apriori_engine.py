"""
WebShield AI - Module 5: Apriori Analysis Module
Applies Association Rule Mining (using mlxtend & Pandas, with a pure-Python fallback)
to discover co-occurrence patterns between vulnerabilities and generate prioritized test lists.
"""

import logging
from typing import List, Dict, Set, Tuple, Any
import pandas as pd
from core.config import HISTORICAL_VULN_DATASET

logger = logging.getLogger("webshield.apriori")


class AprioriEngine:
    def __init__(self, min_support: float = 0.15, min_confidence: float = 0.5):
        self.min_support = min_support
        self.min_confidence = min_confidence
        self.association_rules: List[Dict[str, Any]] = []
        self._mine_rules(HISTORICAL_VULN_DATASET)

    def _mine_rules(self, transactions: List[List[str]]):
        """Mines association rules using mlxtend if available, or pure Python fallback."""
        try:
            from mlxtend.preprocessing import TransactionEncoder
            from mlxtend.frequent_patterns import apriori, association_rules

            te = TransactionEncoder()
            te_ary = te.fit(transactions).transform(transactions)
            df = pd.DataFrame(te_ary, columns=te.columns_)

            frequent_itemsets = apriori(df, min_support=self.min_support, use_colnames=True)
            if not frequent_itemsets.empty:
                rules = association_rules(frequent_itemsets, metric="confidence", min_threshold=self.min_confidence)

                formatted_rules = []
                for _, row in rules.iterrows():
                    antecedents = list(row["antecedents"])
                    consequents = list(row["consequents"])
                    formatted_rules.append({
                        "antecedent": ", ".join(antecedents),
                        "consequent": ", ".join(consequents),
                        "support": round(float(row["support"]), 3),
                        "confidence": round(float(row["confidence"]), 3),
                        "lift": round(float(row["lift"]), 3)
                    })

                self.association_rules = formatted_rules
                logger.info(f"Mined {len(self.association_rules)} association rules using mlxtend.")
                return
        except Exception as e:
            logger.warning(f"mlxtend rule mining encountered: {e}. Executing native Apriori engine.")

        # Pure-Python Apriori Fallback
        self.association_rules = self._native_apriori(transactions)

    def _native_apriori(self, transactions: List[List[str]]) -> List[Dict[str, Any]]:
        """Resilient native implementation of Apriori for vulnerability association mining."""
        total_tx = len(transactions)
        item_counts: Dict[str, int] = {}
        pair_counts: Dict[Tuple[str, str], int] = {}

        for tx in transactions:
            unique_items = sorted(list(set(tx)))
            for item in unique_items:
                item_counts[item] = item_counts.get(item, 0) + 1

            for i in range(len(unique_items)):
                for j in range(i + 1, len(unique_items)):
                    pair = (unique_items[i], unique_items[j])
                    pair_counts[pair] = pair_counts.get(pair, 0) + 1

        rules = []
        for (item_a, item_b), count in pair_counts.items():
            support = count / total_tx
            if support >= self.min_support:
                # Rule A -> B
                conf_a_b = count / item_counts[item_a]
                lift_a_b = conf_a_b / (item_counts[item_b] / total_tx)
                if conf_a_b >= self.min_confidence:
                    rules.append({
                        "antecedent": item_a,
                        "consequent": item_b,
                        "support": round(support, 3),
                        "confidence": round(conf_a_b, 3),
                        "lift": round(lift_a_b, 3)
                    })

                # Rule B -> A
                conf_b_a = count / item_counts[item_b]
                lift_b_a = conf_b_a / (item_counts[item_a] / total_tx)
                if conf_b_a >= self.min_confidence:
                    rules.append({
                        "antecedent": item_b,
                        "consequent": item_a,
                        "support": round(support, 3),
                        "confidence": round(conf_b_a, 3),
                        "lift": round(lift_b_a, 3)
                    })

        rules.sort(key=lambda r: r["confidence"], reverse=True)
        return rules

    def get_related_priorities(self, detected_vuln_types: List[str]) -> Tuple[List[str], List[Dict[str, Any]]]:
        """
        Given the vulnerabilities detected so far, applies association rules to:
        1. Identify expected co-occurring vulnerabilities (priority list).
        2. Return the matching triggered association rules with confidence scores.
        """
        detected_set = set(detected_vuln_types)
        prioritized_targets: Set[str] = set()
        matched_rules: List[Dict[str, Any]] = []

        for rule in self.association_rules:
            antecedents = [a.strip() for a in rule["antecedent"].split(",")]
            if all(a in detected_set for a in antecedents):
                consequents = [c.strip() for c in rule["consequent"].split(",")]
                for c in consequents:
                    if c not in detected_set:
                        prioritized_targets.add(c)
                matched_rules.append(rule)

        # Map prioritized vulnerabilities back to test categories
        vuln_to_test_mapping = {
            "SQL_Injection_Error_Surface": "sql_injection",
            "Reflected_XSS_Surface": "reflected_xss",
            "Missing_CSRF_Token": "csrf_protection",
            "Cookie_Without_HttpOnly": "cookie_security",
            "Cookie_Without_Secure": "cookie_security",
            "Missing_Content_Security_Policy": "security_headers",
            "Missing_X_Frame_Options": "security_headers",
            "Server_Banner_Disclosure": "info_disclosure"
        }

        test_priorities = []
        for target in prioritized_targets:
            test = vuln_to_test_mapping.get(target)
            if test and test not in test_priorities:
                test_priorities.append(test)

        return test_priorities, matched_rules
