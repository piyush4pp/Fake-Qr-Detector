import re
import ipaddress
from pathlib import Path
from urllib.parse import urlparse
from typing import Dict, Any, List

import joblib
import numpy as np


MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishing_model.pkl"

FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens_host",
    "num_underscores",
    "num_slashes",
    "num_at",
    "num_question",
    "num_equals",
    "num_digits",
    "digit_ratio",
    "has_https",
    "has_ip",
    "subdomain_count",
    "suspicious_kw_count",
    "is_shortener",
]

_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly",
}

_SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "update", "kyc", "secure", "bank",
    "banking", "refund", "free", "account", "confirm", "wallet",
    "otp", "claim", "prize", "reward", "suspend", "password", "unlock",
}

_MODEL_CACHE = None


def _has_ip(hostname: str) -> int:
    if not hostname:
        return 0
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return 1
    except ValueError:
        return 0


def extract_url_features(url: str) -> List[float]:
    """
    Extracts 17 fast lexical features from a URL string.
    Used identically by both train_model.py and predict_url_ml().
    """
    url_str = str(url).strip()
    if not url_str.lower().startswith(("http://", "https://")):
        parse_target = "http://" + url_str
    else:
        parse_target = url_str

    parsed = urlparse(parse_target)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    url_len = len(url_str)
    num_digits = sum(ch.isdigit() for ch in url_str)
    digit_ratio = num_digits / max(url_len, 1)

    tokens = set(re.split(r"[^a-zA-Z0-9]+", url_str.lower()))
    kw_count = len(tokens.intersection(_SUSPICIOUS_KEYWORDS))

    subdomain_count = max(hostname.count(".") - 1, 0) if hostname else 0

    return [
        float(url_len),
        float(len(hostname)),
        float(len(path)),
        float(url_str.count(".")),
        float(hostname.count("-")),
        float(url_str.count("_")),
        float(url_str.count("/")),
        float(url_str.count("@")),
        float(url_str.count("?")),
        float(url_str.count("=")),
        float(num_digits),
        float(round(digit_ratio, 4)),
        1.0 if url_str.lower().startswith("https://") else 0.0,
        float(_has_ip(hostname)),
        float(subdomain_count),
        float(kw_count),
        1.0 if hostname in _SHORTENERS else 0.0,
    ]


def _load_model():
    global _MODEL_CACHE
    if _MODEL_CACHE is None and MODEL_PATH.exists():
        _MODEL_CACHE = joblib.load(MODEL_PATH)
    return _MODEL_CACHE


def predict_url_ml(url: str) -> Dict[str, Any]:
    """
    Predicts whether a URL is malicious using the trained Random Forest model.

    Returns:
        dict: {
            "available": bool,
            "prediction": "MALICIOUS" | "SAFE" | None,
            "malicious_probability": float (0.0 to 1.0) | None,
            "ml_score": int (0 to 100),
            "error": str | None
        }
    """
    model = _load_model()
    if model is None:
        return {
            "available": False,
            "prediction": None,
            "malicious_probability": None,
            "ml_score": 0,
            "error": "ML model not found. Run 'python train_model.py' first.",
        }

    try:
        features = np.array([extract_url_features(url)], dtype=float)
        proba = model.predict_proba(features)[0]
        # Index 1 corresponds to malicious class (label=1)
        malicious_prob = float(proba[1])
        ml_score = int(round(malicious_prob * 100))
        label = "MALICIOUS" if malicious_prob >= 0.50 else "SAFE"

        return {
            "available": True,
            "prediction": label,
            "malicious_probability": round(malicious_prob, 4),
            "ml_score": ml_score,
            "error": None,
        }
    except Exception as e:
        return {
            "available": False,
            "prediction": None,
            "malicious_probability": None,
            "ml_score": 0,
            "error": str(e),
        }


# Standalone test block
if __name__ == "__main__":
    samples = [
        "https://www.google.com/search?q=python",
        "https://www.onlinesbi.sbi/",
        "http://sbi-kyc-verify-account-2026.xyz/login.php?id=99182",
        "http://192.168.1.45/secure-bank/update-otp.html",
        "https://paypa1-support-verify.top/claim-refund",
    ]
    for s in samples:
        res = predict_url_ml(s)
        print(f"URL: {s}")
        print(f"  -> {res}")