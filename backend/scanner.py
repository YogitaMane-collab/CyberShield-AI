"""
Loads the trained URL model and scans one URL.
It only analyses the TEXT of the URL. It never opens the link.
"""

import json
from pathlib import Path

import joblib
import pandas as pd
from url_features import FEATURE_NAMES, SUSPICIOUS_WORDS, extract_features

ROOT = Path(__file__).resolve().parent.parent
MODEL_FILE = ROOT / "models" / "url_model.joblib"
METRICS_FILE = ROOT / "models" / "url_metrics.json"

_bundle = None  # the model is loaded once and then reused


def load_model():
    """Load the saved model the first time it is needed."""
    global _bundle
    if _bundle is None:
        if not MODEL_FILE.exists():
            raise FileNotFoundError("URL model not found. Run train_url_model.py first.")
        _bundle = joblib.load(MODEL_FILE)
        if _bundle["feature_names"] != FEATURE_NAMES:
            raise RuntimeError("Model and url_features.py do not match. Train again.")
    return _bundle


def remove_scheme(url):
    """The training data had no http:// or https://, so we remove it
    before predicting. This keeps the model's input similar to what it learned."""
    lowered = url.lower()
    for prefix in ("https://", "http://"):
        if lowered.startswith(prefix):
            return url[len(prefix):]
    return url


def risk_level(score):
    if score >= 65:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def find_warning_signs(url, features):
    """Plain-language warning signs found in the URL text.
    These explain the result. The risk score itself comes from the model."""
    signs = []
    lowered = url.lower()

    if features["is_ip_address"]:
        signs.append("Uses a raw IP address instead of a domain name.")
    if features["at_symbol"]:
        signs.append("Contains an @ symbol, which can hide the real destination.")
    if features["is_shortener"]:
        signs.append("Uses a link shortener, so the real destination is hidden.")
    if features["risky_tld"]:
        signs.append("Ends with a domain type that is often abused (for example .xyz or .top).")
    if features["has_punycode"]:
        signs.append("Contains encoded international characters, sometimes used to imitate real sites.")
    if features["subdomain_count"] >= 3:
        signs.append("Has many subdomains (" + str(features["subdomain_count"]) + ").")
    if features["host_hyphen_count"] >= 2:
        signs.append("The domain name contains several hyphens.")
    if features["url_length"] > 75:
        signs.append("The URL is very long (" + str(features["url_length"]) + " characters).")
    if features["host_digit_count"] >= 4 and not features["is_ip_address"]:
        signs.append("The domain name contains many digits.")
    if features["has_port"]:
        signs.append("Uses an unusual port number.")
    if lowered.startswith("http://"):
        signs.append("Does not use HTTPS (the connection is not encrypted).")

    found_words = [word for word in SUSPICIOUS_WORDS if word in lowered]
    if found_words:
        signs.append("Contains words common in phishing: " + ", ".join(found_words[:6]) + ".")

    return signs


def scan_url(raw_url):
    """Scan one URL and return a dictionary with the score and the reasons."""
    url = (raw_url or "").strip()

    if not url:
        raise ValueError("Please enter a URL.")
    if len(url) > 2000:
        raise ValueError("The URL is too long (maximum 2000 characters).")
    if any(character.isspace() for character in url):
        raise ValueError("A URL cannot contain spaces.")

    bundle = load_model()
    model = bundle["model"]

    # Features for the model (scheme removed, as in the training data)
    model_features = extract_features(remove_scheme(url))
    row = pd.DataFrame([[model_features[name] for name in FEATURE_NAMES]],
                       columns=FEATURE_NAMES)

    # Probability that the URL is phishing, between 0 and 1
    probability = float(model.predict_proba(row)[0][1])
    score = round(probability * 100)

    signs = find_warning_signs(url, extract_features(url))
    if not signs:
        signs = ["No obvious warning signs were found in the URL text."]

    metrics = {}
    if METRICS_FILE.exists():
        metrics = json.loads(METRICS_FILE.read_text())

    return {
        "url": url,
        "risk_score": score,
        "risk_level": risk_level(score),
        "warning_signs": signs,
        "model_accuracy": metrics.get("accuracy"),
        "note": ("This is an estimate based only on the URL text. "
                 "A low score does not guarantee a link is safe."),
    }


# Quick test:  python backend\scanner.py
if __name__ == "__main__":
    for test_url in [
        "https://www.wikipedia.org/wiki/Computer",
        "http://192.168.10.5/secure-login/verify-account.php?id=123",
        "paypal-account-verify.example-secure.xyz/login",
    ]:
        result = scan_url(test_url)
        print("\n" + test_url)
        print("  Score:", result["risk_score"], "| Level:", result["risk_level"])
        for sign in result["warning_signs"]:
            print("   -", sign)