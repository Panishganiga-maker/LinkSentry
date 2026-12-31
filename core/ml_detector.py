from functools import lru_cache
from pathlib import Path
import ipaddress
import re

import joblib
import numpy as np
import tldextract
from urllib.parse import parse_qsl, urlsplit


MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "url_model_v7.joblib"
extractor = tldextract.TLDExtract(suffix_list_urls=())

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "query_length",
    "label_count", "subdomain_count", "is_ip", "at_count",
    "hyphen_count", "underscore_count", "dot_count", "question_count",
    "equals_count", "percent_count", "ampersand_count",
    "special_char_count", "digit_count", "hostname_digit_ratio",
    "path_digit_ratio", "query_digit_ratio", "special_char_ratio",
    "query_parameter_count", "long_digit_sequence",
    "hostname_mixed_alphanumeric_label_count", "suspicious_path_words",
    "known_shortener_pattern", "registered_domain_length",
    "path_special_char_ratio", "query_special_char_ratio"
]


def parse_url(url):
    value = str(url).strip()
    if "://" not in value:
        value = "http://" + value

    try:
        parsed = urlsplit(value)
        return parsed, (parsed.hostname or "").lower()
    except Exception:
        return urlsplit("http://invalid.invalid"), ""


def registered_domain(host):
    if not host:
        return ""
    try:
        result = extractor(host)
        return result.top_domain_under_public_suffix or host
    except Exception:
        return host


def extract_features(url):
    parsed, host = parse_url(url)
    path = parsed.path or ""
    query = parsed.query or ""
    full_url = str(url).lower()

    labels = [part for part in host.split(".") if part]

    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0

    domain = registered_domain(host)

    special_chars = sum(1 for c in full_url if not c.isalnum())
    digits = sum(c.isdigit() for c in full_url)
    hostname_digits = sum(c.isdigit() for c in host)
    path_digits = sum(c.isdigit() for c in path)
    query_digits = sum(c.isdigit() for c in query)

    hostname_mixed_labels = sum(
        1 for label in labels
        if re.search(r"[a-z]", label) and re.search(r"\d", label)
    )

    path_special_chars = sum(
        1 for c in path if c != "/" and not c.isalnum()
    )
    query_special_chars = sum(
        1 for c in query if not c.isalnum()
    )

    parameters = parse_qsl(query, keep_blank_values=True)

    return [
        len(full_url), len(host), len(path), len(query),
        len(labels), max(0, len(labels) - 2), is_ip,
        full_url.count("@"), full_url.count("-"),
        full_url.count("_"), full_url.count("."),
        full_url.count("?"), full_url.count("="),
        full_url.count("%"), full_url.count("&"),
        special_chars, digits,
        hostname_digits / max(1, len(host)),
        path_digits / max(1, len(path)),
        query_digits / max(1, len(query)),
        special_chars / max(1, len(full_url)),
        len(parameters),
        int(bool(re.search(r"\d{4,}", host))),
        hostname_mixed_labels,
        int(bool(re.search(
            r"login|verify|secure|account|update|signin|password",
            path + " " + query
        ))),
        int(bool(re.search(r"bit\.ly|tinyurl|t\.co", host))),
        len(domain),
        path_special_chars / max(1, len(path)),
        query_special_chars / max(1, len(query))
    ]


@lru_cache(maxsize=1)
def load_model():
    if not MODEL_PATH.is_file():
        raise FileNotFoundError("V7 model file was not found.")

    model = joblib.load(MODEL_PATH)

    required = {
        "weights", "bias", "mean", "std", "threshold", "feature_names"
    }
    if not isinstance(model, dict) or not required.issubset(model):
        raise ValueError("Unexpected V7 model format.")

    if list(model["feature_names"]) != FEATURE_NAMES:
        raise ValueError("V7 feature names do not match.")

    expected = (len(FEATURE_NAMES),)
    for key in ("weights", "mean", "std"):
        if np.asarray(model[key]).shape != expected:
            raise ValueError(f"Invalid V7 {key} dimensions.")

    if not np.all(np.asarray(model["std"]) > 0):
        raise ValueError("Invalid V7 standard deviation values.")

    return model


def analyze_url_ml(url):
    try:
        model = load_model()
        features = np.asarray(extract_features(url), dtype=np.float64)

        if features.shape != (len(FEATURE_NAMES),):
            raise ValueError("Incorrect feature count.")

        scaled = (features - model["mean"]) / model["std"]
        logit = float(scaled @ model["weights"] + model["bias"])
        score = float(1 / (1 + np.exp(-np.clip(logit, -500, 500))))

        threshold = float(model["threshold"])
        flagged = score >= threshold

        if flagged:
            prediction = "PHISHING-LIKE"
            finding = (
                f"V7 model flagged this URL as phishing-like "
                f"(score: {score * 100:.1f}%; "
                f"threshold: {threshold * 100:.1f}%)."
            )
        else:
            prediction = "BELOW MODEL THRESHOLD"
            finding = (
                f"V7 model score is below its phishing threshold "
                f"({score * 100:.1f}%). This does not prove the URL is safe."
            )

        return {
            "available": True,
            "score": score,
            "threshold": threshold,
            "is_phishing_like": flagged,
            "prediction": prediction,
            "findings": [finding],
            "error": None
        }

    except Exception as exc:
        return {
            "available": False,
            "score": None,
            "threshold": None,
            "is_phishing_like": None,
            "prediction": "UNAVAILABLE",
            "findings": [
                "V7 analysis is unavailable; other security checks can continue."
            ],
            "error": str(exc)
        }
