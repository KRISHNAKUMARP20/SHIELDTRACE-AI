"""
SHIELDTRACE AI - Adult Domain & Phishing Filter Engine
Utilizes trie/set lookup for zero-latency domain blocking and lexical phishing inspection.
"""

import urllib.parse
from typing import Dict, Any, List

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

        is_phishing = phishing_score >= 0.5

        return {
            "url": url,
            "domain": domain,
            "is_adult_blocked": is_adult,
            "is_phishing": is_phishing,
            "is_punycode": is_punycode,
            "brand_impersonated": brand_impersonation,
            "phishing_risk_score": min(1.0, phishing_score)
        }
