"""
SHIELDTRACE AI - Adult Domain & Phishing Filter Engine
Utilizes trie/set lookup for zero-latency domain blocking and lexical phishing inspection.
"""

import os
import re
import urllib.parse
import numpy as np
from typing import Dict, Any, List
from scanner.threat_intel import ThreatIntelClient

_PHISHING_MODEL = None
_MODEL_PATH = os.path.abspath(os.path.join("ai-engine", "model_registry", "phishing_model.npz"))
if os.path.exists(_MODEL_PATH):
    try:
        _data = np.load(_MODEL_PATH)
        _PHISHING_MODEL = (_data["w"], float(_data["b"]))
    except Exception:
        _PHISHING_MODEL = None

_IP_REGEX = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

ADULT_DOMAIN_SINKHOLE = {
    "pornhub.com",
    "xvideos.com",
    "xnxx.com",
    "redtube.com",
    "youporn.com",
    "xhamster.com",
    "chaturbate.com",
    "livejasmin.com"
}

SUSPICIOUS_TLDS = {".xyz", ".top", ".buzz", ".work", ".click", ".gq", ".cf", ".tk", ".ml"}
TARGETED_BRANDS = ["paypal", "netflix", "apple", "microsoft", "google", "bankofamerica", "chase", "wellsfargo"]

class FilterEngine:
    @staticmethod
    def inspect_url(url: str) -> Dict[str, Any]:
        """Evaluates URL for adult domain category and phishing homograph indicators."""
        parsed = urllib.parse.urlparse(url if "://" in url else f"http://{url}")
        domain = parsed.hostname.lower() if parsed.hostname else url.lower()

        # 1. Adult Filter Evaluation
        is_adult = False
        for adult_dom in ADULT_DOMAIN_SINKHOLE:
            if domain == adult_dom or domain.endswith("." + adult_dom):
                is_adult = True
                break

        # 2. Phishing Heuristics
        is_punycode = domain.startswith("xn--") or ".xn--" in domain
        has_suspicious_tld = any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)

        brand_impersonation = None
        for brand in TARGETED_BRANDS:
            if brand in domain and not (domain == f"{brand}.com" or domain.endswith(f".{brand}.com")):
                brand_impersonation = brand
                break

        phishing_score = 0.0
        if is_punycode:
            phishing_score += 0.4
        if has_suspicious_tld:
            phishing_score += 0.3
        if brand_impersonation:
            phishing_score += 0.5
        if "@" in url:
            phishing_score += 0.3

        gsb = ThreatIntelClient.check_google_safe_browsing(url)
        otx = ThreatIntelClient.check_alienvault_domain(domain)
        if (gsb and gsb.get("is_malicious")) or (otx and otx.get("is_malicious")):
            phishing_score = max(phishing_score, 0.95)

        ai_model_score = None
        if _PHISHING_MODEL is not None:
            w, b = _PHISHING_MODEL
            u = url.lower().strip()
            length = len(u)
            feats = np.array([
                min(length / 100.0, 2.0),
                min(u.count(".") / 5.0, 2.0),
                min(u.count("-") / 5.0, 2.0),
                min(u.count("/") / 6.0, 2.0),
                1.0 if "@" in u else 0.0,
                sum(c.isdigit() for c in u) / max(1, length),
                1.0 if _IP_REGEX.search(u) else 0.0,
                1.0 if has_suspicious_tld else 0.0,
                1.0 if is_punycode else 0.0,
                1.0 if any(k in u for k in ("login", "verify", "secure", "update", "account", "signin", "bank")) else 0.0,
            ], dtype=np.float32)
            z = float(np.clip(feats @ w + b, -30.0, 30.0))
            ai_model_score = round(1.0 / (1.0 + float(np.exp(-z))), 4)
            phishing_score = max(phishing_score, ai_model_score)

        is_phishing = phishing_score >= 0.5

        return {
            "url": url,
            "domain": domain,
            "is_adult_blocked": is_adult,
            "is_phishing": is_phishing,
            "is_punycode": is_punycode,
            "brand_impersonated": brand_impersonation,
            "phishing_risk_score": min(1.0, phishing_score),
            "ai_model_score": ai_model_score,
            "mitre_attack": "T1566 (Phishing)" if is_phishing else None,
            "threat_intel": {"google_safe_browsing": gsb, "alienvault_otx": otx}
        }
