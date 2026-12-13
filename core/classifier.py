"""
WebShield AI - Module 3: Page Classification Module
Uses Scikit-Learn's RandomForestClassifier to categorize web pages based
on their extracted structural and semantic features.
"""

import os
import logging
import joblib
import numpy as np
from typing import Dict, Tuple, List, Any
from sklearn.ensemble import RandomForestClassifier
from core.config import MODEL_PATH, PAGE_TYPES
from core.features import FEATURE_NAMES, FeatureExtractor

logger = logging.getLogger("webshield.classifier")


class PageClassifier:
    def __init__(self):
        self.model: Optional[RandomForestClassifier] = None
        self.classes: List[str] = PAGE_TYPES
        self._load_or_train()

    def _generate_synthetic_training_dataset(self) -> Tuple[np.ndarray, np.ndarray]:
        """
        Generates realistic feature distributions representing real-world web page archetypes:
        Login, Register, Search, Contact, List, Information.
        """
        np.random.seed(42)
        X = []
        y = []

        # Archetype 1: Login Pages (1 form, username + password, login keywords)
        for _ in range(50):
            # num_forms, num_inputs, num_pwd, num_email, num_text, num_textarea, num_btn, has_pwd, kw_login, kw_reg, kw_srch, kw_cont, kw_list, tables, links, text_norm
            num_pwd = np.random.choice([1, 1, 1, 2])
            num_email = np.random.choice([0, 1])
            num_text = np.random.choice([1, 2])
            num_inputs = num_pwd + num_email + num_text
            vec = [
                1.0, num_inputs, num_pwd, num_email, num_text, 0.0, 1.0, 1.0,
                1.0, np.random.choice([0.0, 0.2]), 0.0, 0.0, 0.0,
                0.0, np.random.randint(2, 10), np.random.uniform(0.5, 2.0)
            ]
            X.append(vec)
            y.append("Login")

        # Archetype 2: Register / Sign Up (1 form, name, email, password, confirm password)
        for _ in range(50):
            num_pwd = np.random.choice([2, 2, 1])
            num_email = 1.0
            num_text = np.random.choice([2, 3, 4])
            num_inputs = num_pwd + num_email + num_text
            vec = [
                1.0, num_inputs, num_pwd, num_email, num_text, 0.0, 1.0, 1.0,
                np.random.choice([0.0, 0.5]), 1.0, 0.0, 0.0, 0.0,
                0.0, np.random.randint(2, 12), np.random.uniform(0.5, 3.0)
            ]
            X.append(vec)
            y.append("Register")

        # Archetype 3: Search Pages (1 input, search keywords, few forms)
        for _ in range(50):
            vec = [
                1.0, np.random.choice([1, 2]), 0.0, 0.0, 1.0, 0.0, 1.0, 0.0,
                0.0, 0.0, 1.0, 0.0, np.random.choice([0.0, 0.5]),
                np.random.randint(0, 3), np.random.randint(5, 30), np.random.uniform(1.0, 5.0)
            ]
            X.append(vec)
            y.append("Search")

        # Archetype 4: Contact / Feedback Pages (textarea present, contact keywords, email input)
        for _ in range(50):
            num_textareas = np.random.choice([1, 2])
            num_email = 1.0
            num_text = np.random.choice([1, 2, 3])
            num_inputs = num_email + num_text
            vec = [
                1.0, num_inputs, 0.0, num_email, num_text, num_textareas, 1.0, 0.0,
                0.0, 0.0, 0.0, 1.0, 0.0,
                0.0, np.random.randint(3, 15), np.random.uniform(1.0, 4.0)
            ]
            X.append(vec)
            y.append("Contact")

        # Archetype 5: List / Catalog / Products (tables, list keywords, many links)
        for _ in range(50):
            vec = [
                np.random.choice([0.0, 1.0]), np.random.randint(0, 3), 0.0, 0.0, np.random.randint(0, 2), 0.0, np.random.randint(0, 3), 0.0,
                0.0, 0.0, np.random.choice([0.0, 0.5]), 0.0, 1.0,
                np.random.randint(2, 8), np.random.randint(25, 80), np.random.uniform(3.0, 8.0)
            ]
            X.append(vec)
            y.append("List")

        # Archetype 6: Information / Articles (0 forms, high text length, moderate links)
        for _ in range(50):
            vec = [
                0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
                0.0, 0.0, 0.0, 0.0, 0.0,
                np.random.randint(0, 2), np.random.randint(5, 25), np.random.uniform(4.0, 10.0)
            ]
            X.append(vec)
            y.append("Information")

        return np.array(X), np.array(y)

    def _load_or_train(self):
        """Loads pre-trained Random Forest model or fits a new one and persists to disk."""
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                logger.info(f"Loaded existing Random Forest model from {MODEL_PATH}")
                return
            except Exception as e:
                logger.warning(f"Failed to load existing model: {e}. Retraining...")

        logger.info("Training new Random Forest Classifier for page categorization...")
        X, y = self._generate_synthetic_training_dataset()

        rf = RandomForestClassifier(
            n_estimators=100,
            max_depth=8,
            random_state=42
        )
        rf.fit(X, y)
        self.model = rf

        try:
            joblib.dump(self.model, MODEL_PATH)
            logger.info(f"Trained and saved Random Forest model to {MODEL_PATH}")
        except Exception as e:
            logger.warning(f"Could not save model to disk: {e}")

    def predict(self, features: Dict[str, Any]) -> Tuple[str, float]:
        """
        Predicts page class and returns (predicted_class, confidence_score).
        """
        vec = FeatureExtractor.features_to_vector(features)

        if self.model is not None:
            try:
                probs = self.model.predict_proba([vec])[0]
                best_idx = np.argmax(probs)
                predicted_class = self.model.classes_[best_idx]
                confidence = float(probs[best_idx])
                return predicted_class, round(confidence, 3)
            except Exception as e:
                logger.error(f"Prediction error with model: {e}")

        # Heuristic fallback if model fails
        return self._heuristic_fallback(features)

    def _heuristic_fallback(self, features: Dict[str, Any]) -> Tuple[str, float]:
        """Rule-based fallback for resilient classification."""
        if features.get("has_password", 0) > 0:
            if features.get("has_register_keywords", 0) > 0 or features.get("num_inputs", 0) > 3:
                return "Register", 0.85
            return "Login", 0.90
        if features.get("num_textareas", 0) > 0 and features.get("has_contact_keywords", 0) > 0:
            return "Contact", 0.85
        if features.get("has_contact_keywords", 0) > 0 and features.get("num_inputs", 0) in [2, 3]:
            return "Contact", 0.80
        if features.get("has_search_keywords", 0) > 0 and features.get("num_inputs", 0) <= 2:
            return "Search", 0.80
        if features.get("has_list_keywords", 0) > 0 or features.get("num_tables", 0) > 1:
            return "List", 0.75
        return "Information", 0.80
