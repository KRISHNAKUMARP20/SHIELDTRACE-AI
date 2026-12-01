"""
SHIELDTRACE AI - Live Threat Intelligence Client
Integrates VirusTotal v3, Google Safe Browsing v4, AbuseIPDB v2, and AlienVault OTX.
Keys are loaded from environment variables or .env (never hardcoded).
"""

import os
import json
import urllib.request
import urllib.error
from typing import Dict, Any, Optional


def _load_env_file():
    env_path = os.path.abspath(".env")
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())
    except OSError:
        pass


_load_env_file()


class ThreatIntelClient:
    @staticmethod
    def check_virustotal_hash(sha256: str) -> Optional[Dict[str, Any]]:
        api_key = os.environ.get("VIRUSTOTAL_API_KEY")
        if not api_key:
            return None
        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        req = urllib.request.Request(url, headers={"x-apikey": api_key})
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode())
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                return {
                    "provider": "virustotal",
                    "malicious_count": malicious,
                    "suspicious_count": suspicious,
                    "is_malicious": malicious > 0
                }
        except Exception:
            return None

    @staticmethod
    def check_google_safe_browsing(target_url: str) -> Optional[Dict[str, Any]]:
        api_key = os.environ.get("GOOGLE_SAFE_BROWSING_KEY")
        if not api_key:
            return None
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        payload = json.dumps({
            "client": {"clientId": "shieldtrace-ai", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": target_url}]
            }
        }).encode("utf-8")
        req = urllib.request.Request(endpoint, data=payload, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode())
                matches = data.get("matches", [])
                return {
                    "provider": "google_safe_browsing",
                    "is_malicious": len(matches) > 0,
                    "threat_types": [m.get("threatType") for m in matches]
                }
        except Exception:
            return None

    @staticmethod
    def check_alienvault_domain(domain: str) -> Optional[Dict[str, Any]]:
        api_key = os.environ.get("ALIENVAULT_OTX_API_KEY")
        if not api_key:
            return None
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
        req = urllib.request.Request(url, headers={"X-OTX-API-KEY": api_key})
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode())
                pulse_count = data.get("pulse_info", {}).get("count", 0)
                return {
                    "provider": "alienvault_otx",
                    "pulse_count": pulse_count,
                    "is_malicious": pulse_count > 0
                }
        except Exception:
            return None
