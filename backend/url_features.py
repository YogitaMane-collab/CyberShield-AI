"""
Turns a URL (text) into numbers that a machine learning model can use.
This file NEVER opens or visits the URL. It only reads the text.
"""

import math
import re
from urllib.parse import urlparse

# Words that often appear in phishing URLs
SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "confirm", "password", "paypal", "wallet", "billing", "suspend",
    "unlock", "alert", "invoice", "payment", "credential", "authenticate",
]

# Link shortening services hide the real destination
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
}

# Top-level domains that are often abused (not bad by themselves)
RISKY_TLDS = {"zip", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work"}

IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def shannon_entropy(text):
    """Measures how random a text looks. Random-looking domains score higher."""
    if not text:
        return 0.0
    counts = {}
    for character in text:
        counts[character] = counts.get(character, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_features(raw_url):
    """Return a dictionary of number features for one URL."""
    raw_url = (raw_url or "").strip()

    # Remember what the user typed, before we add anything
    has_scheme = "://" in raw_url
    uses_https = 1 if raw_url.lower().startswith("https://") else 0

    # urlparse needs a scheme to find the host name correctly
    url = raw_url if has_scheme else "http://" + raw_url

    parse_error = 0
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        has_port = 1 if parsed.port else 0
    except ValueError:
        parse_error = 1
        parsed = urlparse("http://invalid")
        host = ""
        has_port = 0

    path = parsed.path or ""
    query = parsed.query or ""
    labels = host.split(".") if host else []
    tld = labels[-1] if len(labels) > 1 else ""

    # Everything after "http://", in lower case, used for keyword search
    readable_part = (host + path + "?" + query).lower()

    digit_count = sum(character.isdigit() for character in raw_url)
    url_length = len(raw_url)

    return {
        "url_length": url_length,
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": raw_url.count("."),
        "hyphen_count": raw_url.count("-"),
        "underscore_count": raw_url.count("_"),
        "digit_count": digit_count,
        "digit_ratio": round(digit_count / url_length, 4) if url_length else 0,
        "at_symbol": 1 if "@" in raw_url else 0,
        "param_count": query.count("="),
        "ampersand_count": query.count("&"),
        "percent_count": raw_url.count("%"),
        "path_depth": path.count("/"),
        "double_slash_in_path": 1 if "//" in path else 0,
        "subdomain_count": max(len(labels) - 2, 0),
        "host_hyphen_count": host.count("-"),
        "host_digit_count": sum(character.isdigit() for character in host),
        "longest_label": max((len(label) for label in labels), default=0),
        "is_ip_address": 1 if IP_PATTERN.match(host) else 0,
        "has_port": has_port,
        "uses_https": uses_https,
        "has_punycode": 1 if "xn--" in host else 0,
        "suspicious_word_count": sum(readable_part.count(word) for word in SUSPICIOUS_WORDS),
        "is_shortener": 1 if host in SHORTENERS else 0,
        "risky_tld": 1 if tld in RISKY_TLDS else 0,
        "host_entropy": round(shannon_entropy(host), 4),
        "parse_error": parse_error,
    }


# The fixed list of feature names, in a fixed order. The model needs this.
FEATURE_NAMES = list(extract_features("http://example.com").keys())


def features_as_list(raw_url):
    """Return the feature numbers in the same order every time."""
    features = extract_features(raw_url)
    return [features[name] for name in FEATURE_NAMES]


# Quick test: run  python backend\url_features.py
if __name__ == "__main__":
    test_urls = [
        "https://www.wikipedia.org/wiki/Computer",
        "http://192.168.10.5/secure-login/verify-account.php?id=123",
        "paypal-account-verify.example-secure.xyz/login",
    ]
    for test_url in test_urls:
        print("\n" + test_url)
        for name, value in extract_features(test_url).items():
            if value:
                print("   ", name, "=", value)