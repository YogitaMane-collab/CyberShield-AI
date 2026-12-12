"""
Scans one email (text only) with the trained email model.
It never opens links or attachments.

Scoring: the machine learning model gives the base score. A few simple,
readable rules then check the model. The rules can lower a High score to
Medium when there is no supporting evidence, and raise a Low score to Medium
when there is a lot of evidence. Any change is shown to the user.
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
    "urgent", "immediately", "act now", "within 24 hours", "within 48 hours",
    "final notice", "account suspended", "account will be closed",
    "account has been locked", "account has been limited", "verify your account",
    "confirm your identity", "unusual activity", "limited time", "expires today",
    "failure to act",
]
SENSITIVE_PHRASES = [
    "password", "username", "credit card", "debit card", "card number", "cvv",
    "bank account", "account number", "social security", "otp", "pin",
    "passcode", "copy of your id",
]
SCAM_PHRASES = [
    "you have won", "you won", "lottery", "claim your prize", "lucky winner",
    "processing fee", "wire transfer", "inheritance", "beneficiary",
    "gift card", "western union", "million dollars",
]

_bundle = None


def load_model():
    global _bundle
    if _bundle is None:
        if not MODEL_FILE.exists():
            raise FileNotFoundError("Email model not found. Run train_email_model.py first.")
        _bundle = joblib.load(MODEL_FILE)
    return _bundle["model"]


def find_phrases(text, phrases):
    """Whole-word phrase search (so 'pin' does not match 'shipping')."""
    lowered = text.lower()
    return [p for p in phrases if re.search(r"\b" + re.escape(p) + r"\b", lowered)]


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


def adjust_score(model_score, evidence):
    """Let simple rules check the model. Returns (score, explanation or None)."""
    if model_score >= 65 and evidence == 0:
        return 55, ("The model rated this email high, but the simple checks found no urgent "
                    "wording, no requests for sensitive details, no scam phrases and no "
                    "dangerous links. The score was lowered to Medium because the result "
                    "is uncertain.")
    if model_score < 35 and evidence >= 2:
        return 40, ("The model rated this email low, but the simple checks found several "
                    "phishing signs. The score was raised to Medium. Treat this email "
                    "with care.")
    return model_score, None


def scan_email(raw_text):
    text = (raw_text or "").strip()

    if len(text) < MIN_CHARS or len(text.split()) < MIN_WORDS:
        raise ValueError("That is too short to analyse. Paste the full email, subject and message (at least 10 words), not only an address. To check a link, use the URL Scanner.")
    if len(text) > MAX_CHARS:
        raise ValueError("The email is too long (maximum 20000 characters).")

    model = load_model()
    model_score = round(float(model.predict_proba([text])[0][1]) * 100)

    link_count, checked_links = check_links(text)
    urgent = find_phrases(text, URGENT_PHRASES)
    sensitive = find_phrases(text, SENSITIVE_PHRASES)
    scam = find_phrases(text, SCAM_PHRASES)
    risky_links = [item for item in checked_links if item["risk_level"] == "High"]

    evidence = sum(1 for group in (urgent, sensitive, scam, risky_links) if group)
    score, adjustment = adjust_score(model_score, evidence)

    signs = []
    if adjustment:
        signs.append(adjustment)
    if urgent:
        signs.append("Uses urgent or threatening language: " + ", ".join(urgent[:4]) + ".")
    if sensitive:
        signs.append("Mentions sensitive details: " + ", ".join(sensitive[:4]) + ".")
    if scam:
        signs.append("Uses wording common in scams: " + ", ".join(scam[:4]) + ".")
    if link_count:
        signs.append("Contains " + str(link_count) + " link(s). Do not click links you do not trust.")
    if risky_links:
        signs.append(str(len(risky_links)) + " link(s) in this email look high risk.")
    if not signs:
        signs = ["No obvious warning signs were found by the simple rules."]

    metrics = {}
    if METRICS_FILE.exists():
        metrics = json.loads(METRICS_FILE.read_text())

    return {
        "preview": " ".join(text.split())[:200],
        "risk_score": score,
        "model_score": model_score,
        "risk_level": risk_level(score),
        "model_words": top_phishing_words(model, text),
        "warning_signs": signs,
        "links": checked_links,
        "model_accuracy": metrics.get("accuracy"),
        "note": ("This is an estimate based only on the email text. "
                 "A low score does not guarantee an email is safe."),
    }
