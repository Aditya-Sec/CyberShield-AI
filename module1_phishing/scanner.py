import os
import re
import json
import requests
import base64
from urllib.parse import urlparse
from dotenv import load_dotenv
import os

ROOT_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

ENV_PATH = os.path.join(ROOT_DIR, ".env")

load_dotenv(dotenv_path=ENV_PATH)

VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_API_KEY")
PHISHTANK_KEY  = os.getenv("PHISHTANK_API_KEY")

# ── Suspicious patterns ─────────────────────
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm",
    "banking", "paypal", "amazon", "netflix", "apple", "microsoft",
    "password", "signin", "credential", "wallet", "support", "billing"
]

SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz",
    ".top", ".click", ".link", ".online", ".site"
]

TOP_BRANDS = [
    "paypal", "amazon", "netflix", "apple", "microsoft", "google",
    "facebook", "instagram", "twitter", "linkedin", "dropbox",
    "adobe", "ebay", "wellsfargo", "chase", "citibank"
]

# ── Feature Extraction ──────────────────────
def extract_features(url):
    """Extract 13 URL features for scoring."""
    features = {}
    try:
        if not url.startswith("http"):
            url = "http://" + url
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path   = parsed.path.lower()
        full   = url.lower()

        features["url_length"]          = len(url)
        features["has_https"]           = 1 if url.startswith("https") else 0
        features["dot_count"]           = domain.count(".")
        features["hyphen_count"]        = domain.count("-")
        features["suspicious_keywords"] = sum(1 for k in SUSPICIOUS_KEYWORDS if k in full)
        features["suspicious_tld"]      = 1 if any(domain.endswith(t) for t in SUSPICIOUS_TLDS) else 0
        features["has_ip"]              = 1 if re.match(r"\d+\.\d+\.\d+\.\d+", domain) else 0
        features["brand_in_subdomain"]  = 0
        parts = domain.split(".")
        if len(parts) > 2:
            subdomain = ".".join(parts[:-2])
            if any(b in subdomain for b in TOP_BRANDS):
                features["brand_in_subdomain"] = 1
        features["path_length"]         = len(path)
        features["query_params"]        = len(parsed.query.split("&")) if parsed.query else 0
        features["subdomain_count"]     = max(0, len(parts) - 2)
        features["at_symbol"]           = 1 if "@" in url else 0
        features["double_slash"]        = 1 if "//" in parsed.path else 0
    except Exception as e:
        features["error"] = str(e)
    return features


# ── Rule-Based Scoring ──────────────────────
def score_features(features):
    """Score URL features. Returns (score 0-100, list of reasons)."""
    score   = 0
    reasons = []

    if features.get("url_length", 0) > 75:
        score += 15
        reasons.append(f"URL is very long ({features['url_length']} characters)")

    if features.get("has_https", 1) == 0:
        score += 20
        reasons.append("No HTTPS — connection is not encrypted")

    if features.get("dot_count", 0) > 3:
        score += 10
        reasons.append(f"Too many dots in domain ({features['dot_count']})")

    if features.get("hyphen_count", 0) > 1:
        score += 10
        reasons.append(f"Multiple hyphens in domain ({features['hyphen_count']})")

    kw = features.get("suspicious_keywords", 0)
    if kw > 0:
        score += kw * 12
        reasons.append(f"Contains {kw} suspicious keyword(s) like 'login', 'verify', 'secure'")

    if features.get("suspicious_tld", 0):
        score += 25
        reasons.append("Uses a suspicious free domain extension (.tk, .xyz, etc.)")

    if features.get("has_ip", 0):
        score += 30
        reasons.append("URL uses raw IP address instead of domain name")

    if features.get("brand_in_subdomain", 0):
        score += 25
        reasons.append("Brand name found in subdomain — possible impersonation attack")

    if features.get("at_symbol", 0):
        score += 20
        reasons.append("Contains @ symbol — used to deceive users about real destination")

    if features.get("double_slash", 0):
        score += 15
        reasons.append("Contains double slash in path — redirection trick")

    if features.get("subdomain_count", 0) > 2:
        score += 10
        reasons.append(f"Excessive subdomains ({features['subdomain_count']}) — obfuscation attempt")

    return min(score, 100), reasons


# ── VirusTotal API ──────────────────────────
def check_virustotal(url):
    """Check URL against VirusTotal's 87 antivirus engines."""
    if not VIRUSTOTAL_KEY or VIRUSTOTAL_KEY == "your_virustotal_key_here":
        return {"error": "VirusTotal API key not configured"}
    try:
        url_id  = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VIRUSTOTAL_KEY}
        r = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers, timeout=15
        )
        if r.status_code == 200:
            data     = r.json()
            stats    = data["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            total     = sum(stats.values())
            return {
                "malicious": malicious,
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "total": total,
                "found": True
            }
        elif r.status_code == 404:
            return {"found": False, "malicious": 0, "total": 0}
    except requests.exceptions.Timeout:
        return {"error": "VirusTotal request timed out"}
    except Exception as e:
        return {"error": str(e)}
    return None


# ── PhishTank API ───────────────────────────
def check_phishtank(url):
    """Check URL against PhishTank's verified phishing database."""
    if not PHISHTANK_KEY or PHISHTANK_KEY == "your_phishtank_key_here":
        return {"error": "PhishTank API key not configured"}
    try:
        data = {
            "url":     url,
            "format":  "json",
            "app_key": PHISHTANK_KEY
        }
        r = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data=data, timeout=10
        )
        if r.status_code == 200:
            result   = r.json()
            in_db    = result.get("results", {}).get("in_database", False)
            verified = result.get("results", {}).get("verified", False)
            return {"in_database": in_db, "verified": verified}
    except requests.exceptions.Timeout:
        return {"error": "PhishTank request timed out"}
    except Exception as e:
        return {"error": str(e)}
    return None


# ── Main Scan Function ──────────────────────
def scan_url(url):
    """
    Full phishing scan pipeline.
    Returns dict with verdict, confidence, reasons, and API results.
    """
    url = url.strip()
    result = {
        "url":           url,
        "verdict":       "SAFE",
        "confidence":    0,
        "reasons":       [],
        "features":      {},
        "virustotal":    None,
        "phishtank":     None,
        "feature_score": 0
    }

    # Step 1 — Feature extraction and scoring
    features          = extract_features(url)
    score, reasons    = score_features(features)
    result["features"]      = features
    result["feature_score"] = score
    result["reasons"]       = reasons

    # Step 2 — VirusTotal check
    vt = check_virustotal(url)
    result["virustotal"] = vt
    if vt and not vt.get("error") and vt.get("malicious", 0) > 0:
        extra = min(vt["malicious"] * 5, 30)
        score = min(100, score + extra)
        result["reasons"].append(
            f"VirusTotal: {vt['malicious']}/{vt['total']} antivirus engines flagged this URL"
        )

    # Step 3 — PhishTank check
    pt = check_phishtank(url)
    result["phishtank"] = pt
    if pt and not pt.get("error") and pt.get("in_database"):
        score = min(100, score + 40)
        result["reasons"].append(
            "URL found in PhishTank verified phishing database"
        )

    # Final verdict
    result["confidence"] = score
    if score >= 60:
        result["verdict"] = "PHISHING"
    elif score >= 30:
        result["verdict"] = "SUSPICIOUS"
    else:
        result["verdict"] = "SAFE"

    return result

if __name__ == "__main__":
    print("Scanner loaded successfully")
