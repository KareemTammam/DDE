"""Column-level PII classifier.

Combines column name signals (TF-IDF char n-grams) with value statistics.
Falls back gracefully if the trained model is missing.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

import joblib
import numpy as np
import pandas as pd

from rules import (
    _digits_only,
    _is_null,
    _to_text,
    detect_credit_card,
    detect_email,
    detect_egyptian_national_id,
    detect_iban,
    detect_ipv4,
    detect_phone,
    detect_secret,
    detect_ssn,
    shannon_entropy,
)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "models", "pii_column_model.joblib")

# Common PII-like name hints (used as feature + fallback)
NAME_HINTS = {
    "email": ["email", "e-mail", "mail", "correo"],
    "phone": ["phone", "mobile", "tel", "telephone", "cell", "contact", "msisdn", "whatsapp"],
    "name": ["name", "first_name", "last_name", "full_name", "firstname", "lastname", "surname", "fname", "lname", "customer_name", "client_name"],
    "address": ["address", "addr", "street", "city", "state", "zip", "postal", "country", "location"],
    "national_id": ["national_id", "nationalid", "ssn", "nid", "id_number", "idnumber", "passport", "cin", "identity"],
    "dob": ["dob", "birth", "birthday", "date_of_birth", "birthdate"],
    "financial": ["salary", "income", "iban", "account", "card", "credit", "debit", "bank", "pan"],
    "secret": ["password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "access_key", "auth", "credential", "private_key"],
    "network": ["ip", "ip_address", "ipv4", "ipv6"],
}

SAFE_NAME_HINTS = [
    "product", "category", "sku", "price", "quantity", "qty", "amount", "total", "discount",
    "status", "type", "code", "color", "size", "brand", "model", "description", "notes",
    "created_at", "updated_at", "date", "time", "year", "month", "day", "is_", "has_",
    "count", "score", "rating", "index", "id"  # generic id is ambiguous but often safe
]


@dataclass
class ModelPrediction:
    is_pii: bool
    pii_probability: float
    predicted_label: str  # e.g. 'pii' or 'safe'
    top_signals: List[str]


def _safe_series(values: Sequence[Any]) -> List[str]:
    out = []
    for v in values:
        if _is_null(v):
            continue
        out.append(_to_text(v))
    return out


def _name_hint_features(name: str) -> Dict[str, float]:
    n = (name or "").lower().strip()
    n_norm = re.sub(r"[^a-z0-9]+", "_", n)
    feats: Dict[str, float] = {}
    for group, hints in NAME_HINTS.items():
        feats[f"name_hint_{group}"] = 1.0 if any(h in n_norm or h in n for h in hints) else 0.0
    feats["name_hint_safe"] = 1.0 if any(h in n_norm for h in SAFE_NAME_HINTS) else 0.0
    feats["name_len"] = min(len(n), 80) / 80.0
    feats["name_has_underscore"] = 1.0 if "_" in n else 0.0
    feats["name_has_digit"] = 1.0 if any(c.isdigit() for c in n) else 0.0
    return feats


def extract_features(column_name: str, values: Sequence[Any]) -> Dict[str, float]:
    """Extract numeric features from a column (name + values)."""
    vals = _safe_series(values)
    n = len(vals)
    feats: Dict[str, float] = {}
    feats.update(_name_hint_features(column_name))

    if n == 0:
        # empty column defaults
        for k in [
            "frac_email", "frac_phone", "frac_nid", "frac_card", "frac_iban", "frac_ssn", "frac_ipv4", "frac_secret",
            "avg_len", "std_len", "unique_ratio", "digit_ratio", "alpha_ratio", "space_ratio", "at_ratio",
            "avg_entropy", "max_entropy", "pct_has_digit", "pct_has_alpha", "pct_all_digits", "pct_contains_at",
            "pct_contains_plus", "avg_token_count",
        ]:
            feats[k] = 0.0
        return feats

    lengths = [len(v) for v in vals]
    feats["avg_len"] = float(np.mean(lengths))
    feats["std_len"] = float(np.std(lengths))
    feats["unique_ratio"] = float(len(set(vals)) / n)
    feats["avg_entropy"] = float(np.mean([shannon_entropy(v) for v in vals[:200]]))
    feats["max_entropy"] = float(np.max([shannon_entropy(v) for v in vals[:200]]))

    def char_ratio(pred):
        total = sum(len(v) for v in vals)
        if total == 0:
            return 0.0
        return sum(sum(1 for c in v if pred(c)) for v in vals) / total

    feats["digit_ratio"] = char_ratio(str.isdigit)
    feats["alpha_ratio"] = char_ratio(str.isalpha)
    feats["space_ratio"] = char_ratio(lambda c: c.isspace())
    at_total = sum(len(v) for v in vals)
    feats["at_ratio"] = (sum(v.count("@") for v in vals) / at_total) if at_total else 0.0

    feats["pct_has_digit"] = float(np.mean([any(c.isdigit() for c in v) for v in vals]))
    feats["pct_has_alpha"] = float(np.mean([any(c.isalpha() for c in v) for v in vals]))
    feats["pct_all_digits"] = float(np.mean([v.strip().isdigit() for v in vals]))
    feats["pct_contains_at"] = float(np.mean(["@" in v for v in vals]))
    feats["pct_contains_plus"] = float(np.mean(["+" in v for v in vals]))
    feats["avg_token_count"] = float(np.mean([len(re.split(r"\s+", v.strip())) for v in vals if v.strip()]))

    # Rule-based fractions (cheap signals for the model)
    # Use a cap for speed
    sample = vals[:300]
    t = len(sample)
    feats["frac_email"] = detect_email(sample).matches / max(1, t)
    feats["frac_phone"] = detect_phone(sample).matches / max(1, t)
    feats["frac_nid"] = detect_egyptian_national_id(sample).matches / max(1, t)
    feats["frac_card"] = detect_credit_card(sample).matches / max(1, t)
    feats["frac_iban"] = detect_iban(sample).matches / max(1, t)
    feats["frac_ssn"] = detect_ssn(sample).matches / max(1, t)
    feats["frac_ipv4"] = detect_ipv4(sample).matches / max(1, t)
    feats["frac_secret"] = detect_secret(sample).matches / max(1, t)

    return feats


def features_to_frame(feature_dicts: List[Dict[str, float]]) -> pd.DataFrame:
    df = pd.DataFrame(feature_dicts).fillna(0.0)
    # stable column order
    return df.reindex(sorted(df.columns), axis=1)


def _heuristic_predict(column_name: str, values: Sequence[Any]) -> ModelPrediction:
    """Fallback when no trained model is available."""
    feats = extract_features(column_name, values)
    score = 0.0
    signals: List[str] = []

    # Strong rule signals
    rule_map = [
        ("frac_email", "email pattern"),
        ("frac_phone", "phone pattern"),
        ("frac_nid", "national ID pattern"),
        ("frac_card", "credit card pattern"),
        ("frac_iban", "IBAN pattern"),
        ("frac_ssn", "SSN pattern"),
        ("frac_secret", "secret/token pattern"),
        ("frac_ipv4", "IP address pattern"),
    ]
    for key, label in rule_map:
        v = feats.get(key, 0.0)
        if v >= 0.2:
            weight = 0.55 if key != "frac_ipv4" else 0.35
            score += weight * min(1.0, v * 1.5)
            signals.append(f"{label} ({v:.0%})")

    # Name hints
    hint_map = [
        ("name_hint_email", "column name suggests email"),
        ("name_hint_phone", "column name suggests phone"),
        ("name_hint_name", "column name suggests personal name"),
        ("name_hint_address", "column name suggests address"),
        ("name_hint_national_id", "column name suggests national ID"),
        ("name_hint_dob", "column name suggests DOB"),
        ("name_hint_financial", "column name suggests financial data"),
        ("name_hint_secret", "column name suggests secret/credential"),
        ("name_hint_network", "column name suggests network identifier"),
    ]
    for key, label in hint_map:
        if feats.get(key, 0.0) > 0:
            score += 0.18
            signals.append(label)

    if feats.get("name_hint_safe", 0.0) > 0 and score < 0.6:
        score -= 0.1

    # Clamp
    prob = max(0.0, min(0.99, score))
    is_pii = prob >= 0.45
    if not signals:
        signals.append("no strong PII signals")
    return ModelPrediction(
        is_pii=is_pii,
        pii_probability=round(prob, 4),
        predicted_label="pii" if is_pii else "safe",
        top_signals=signals[:5],
    )


class PiiColumnModel:
    def __init__(self, model_path: str = MODEL_PATH):
        self.model_path = model_path
        self.bundle: Optional[Dict[str, Any]] = None
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.model_path):
            try:
                self.bundle = joblib.load(self.model_path)
            except Exception:
                self.bundle = None
        else:
            self.bundle = None

    @property
    def is_loaded(self) -> bool:
        return self.bundle is not None and "pipeline" in self.bundle

    def predict(self, column_name: str, values: Sequence[Any]) -> ModelPrediction:
        if not self.is_loaded:
            return _heuristic_predict(column_name, values)

        feats = extract_features(column_name, values)
        X = features_to_frame([feats])
        pipeline = self.bundle["pipeline"]
        feature_columns = self.bundle.get("feature_columns")
        if feature_columns:
            for c in feature_columns:
                if c not in X.columns:
                    X[c] = 0.0
            X = X[feature_columns]

        try:
            prob = float(pipeline.predict_proba(X)[0][1])
        except Exception:
            # Some models may not support predict_proba
            pred = int(pipeline.predict(X)[0])
            prob = 0.9 if pred == 1 else 0.1

        # Build human signals
        signals = []
        for key, label in [
            ("frac_email", "email pattern"),
            ("frac_phone", "phone pattern"),
            ("frac_nid", "national ID pattern"),
            ("frac_card", "card pattern"),
            ("frac_secret", "secret pattern"),
            ("frac_iban", "IBAN pattern"),
            ("frac_ssn", "SSN pattern"),
        ]:
            if feats.get(key, 0.0) >= 0.1:
                signals.append(f"{label} ({feats[key]:.0%})")
        for key, label in [
            ("name_hint_email", "name hints email"),
            ("name_hint_phone", "name hints phone"),
            ("name_hint_name", "name hints personal name"),
            ("name_hint_address", "name hints address"),
            ("name_hint_national_id", "name hints ID"),
            ("name_hint_financial", "name hints financial"),
            ("name_hint_secret", "name hints secret"),
        ]:
            if feats.get(key, 0.0) > 0:
                signals.append(label)
        if not signals:
            signals.append("model decision based on value/name patterns")

        return ModelPrediction(
            is_pii=prob >= 0.5,
            pii_probability=round(prob, 4),
            predicted_label="pii" if prob >= 0.5 else "safe",
            top_signals=signals[:5],
        )

    def predict_many(self, columns: List[Dict[str, Any]]) -> List[ModelPrediction]:
        """Predict for many columns. Each item: {'name': str, 'values': [...]}"""
        return [self.predict(c["name"], c.get("values", [])) for c in columns]


def load_model(model_path: str = MODEL_PATH) -> PiiColumnModel:
    return PiiColumnModel(model_path=model_path)
