"""
Scans one email (text only) with the trained email model.
It never opens links or attachments.
"""

import json
import re
from pathlib import Path

import joblib
from scanner import risk_level, scan_url

ROOT = Path(__file__).resolve().parent.parent
MODEL_FILE = ROOT / "models" / "email_model.joblib"
METRICS_FILE = ROOT / "models" / "email_metrics.json"

MIN_CHARS = 20
MIN_WORDS = 10
MAX_CHARS = 20000
MAX_LINKS_CHECKED = 5

URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)

URGENT_PHRASES = [
    "urgent", "immediately", "act now", "within 24 hours", "final notice",
    "account suspended", "account will be closed", "verify your account",
    "confirm your identity", "unusual activity", "limited time", "expires today",
]
CREDENTIAL_PHRASES = [
    "password", "login", "log in", "sign in", "username", "credit card",
    "card number", "bank account", "social security", "otp", "pin",
]

_bundle = None


def load_model():
    global _bundle
    if _bundle is None:
        if not MODEL_FILE.exists():
            raise FileNotFoundError("Email model not found. Run train_email_model.py first.")
        _bundle = joblib.load(MODEL_FILE)
    return _bundle["model"]


def top_phishing_words(model, text, count=8):
    """Words in THIS email that pushed the model towards 'phishing'."""
    tfidf = model.named_steps["tfidf"]
    classifier = model.named_steps["classifier"]
    names = tfidf.get_feature_names_out()
    weights = classifier.coef_[0]

    row = tfidf.transform([text]).tocoo()
    contributions = [(names[col], value * weights[col]) for col, value in zip(row.col, row.data)]
    contributions = [item for item in contributions if item[1] > 0]
    contributions.sort(key=lambda item: -item[1])
    return [word for word, _ in contributions[:count]]


def check_links(text):
    """Find links and score each one with the URL model. Nothing is opened."""
    found = []
    for link in URL_PATTERN.findall(text):
        link = link.rstrip(".,;:")
        if link not in found:
            found.append(link)

    checked = []
    for link in found[:MAX_LINKS_CHECKED]:
        try:
            result = scan_url(link)
            checked.append({"url": link[:200], "risk_score": result["risk_score"],
                            "risk_level": result["risk_level"]})
        except (ValueError, FileNotFoundError, RuntimeError):
            continue
    return len(found), checked


def find_warning_signs(text, link_count, checked_links):
    lowered = text.lower()
    signs = []

    urgent = [phrase for phrase in URGENT_PHRASES if phrase in lowered]
    if urgent:
        signs.append("Uses urgent or threatening language: " + ", ".join(urgent[:4]) + ".")

    asks = [phrase for phrase in CREDENTIAL_PHRASES if phrase in lowered]
    if asks:
        signs.append("Mentions sensitive details: " + ", ".join(asks[:4]) + ".")

    if link_count:
        signs.append("Contains " + str(link_count) + " link(s). Do not click links you do not trust.")

    risky = [item for item in checked_links if item["risk_level"] == "High"]
    if risky:
        signs.append(str(len(risky)) + " link(s) in this email look high risk.")

    return signs


def scan_email(raw_text):
    text = (raw_text or "").strip()

    if len(text) < MIN_CHARS or len(text.split()) < MIN_WORDS:
        raise ValueError("That is too short to analyse. Paste the full email, subject and message (at least 10 words), not only an address. To check a link, use the URL Scanner.")
    if len(text) > MAX_CHARS:
        raise ValueError("The email is too long (maximum 20000 characters).")

    model = load_model()
    probability = float(model.predict_proba([text])[0][1])
    score = round(probability * 100)

    link_count, checked_links = check_links(text)
    signs = find_warning_signs(text, link_count, checked_links)
    if not signs:
        signs = ["No obvious warning signs were found by the simple rules."]

    metrics = {}
    if METRICS_FILE.exists():
        metrics = json.loads(METRICS_FILE.read_text())

    return {
        "preview": " ".join(text.split())[:200],
        "risk_score": score,
        "risk_level": risk_level(score),
        "model_words": top_phishing_words(model, text),
        "warning_signs": signs,
        "links": checked_links,
        "model_accuracy": metrics.get("accuracy"),
        "note": ("This is an estimate based only on the email text. "
                 "A low score does not guarantee an email is safe."),
    }
