"""
SHIELDTRACE AI - Scanner Engine (Linux Agent)
Integrates SHA-256/MD5 hashing, entropy calculation, and YARA rule evaluation.
"""

import math
import hashlib
import os
import yara
from typing import Dict, Any, List
from scanner.ai_predictor import AIPredictor
from scanner.threat_intel import ThreatIntelClient

EICAR_YARA_RULE = r'''
rule EICAR_Test_File {
    meta:
        description = "Standard EICAR anti-malware test file"
        author = "SHIELDTRACE AI"
        severity = "high"
        category = "test_signature"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_Shell_Dropper {
    meta:
        description = "Detects embedded wget/curl execution scripts with remote execution flags"
        author = "SHIELDTRACE AI"
        severity = "medium"
        category = "dropper"
    strings:
        $s1 = "/bin/sh -c" ascii
        $s2 = "wget -q -O" ascii
        $s3 = "curl -fsSL" ascii
        $s4 = "| bash" ascii
        $s5 = "| sh" ascii
    condition:
        $s1 and ($s2 or $s3) and ($s4 or $s5)
}
'''

class ScannerEngine:
    def __init__(self, yara_rules_source: str = EICAR_YARA_RULE):
        self.rules = yara.compile(source=yara_rules_source)

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """Calculates Shannon entropy of byte data (0.0 to 8.0)."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        byte_counts = [0] * 256
        for b in data:
            byte_counts[b] += 1
        for count in byte_counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 4)

    def scan_file(self, filepath: str) -> Dict[str, Any]:
        """Performs a real forensic file scan on the specified path."""
        if not os.path.exists(filepath):
            return {"error": "File not found", "is_infected": False}

        file_size = os.path.getsize(filepath)
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()

        with open(filepath, "rb") as f:
            content = f.read()

        sha256.update(content)
        md5.update(content)

        sha256_hex = sha256.hexdigest()
        entropy = self.calculate_entropy(content)
        matches = self.rules.match(data=content)
        ai_result = AIPredictor.predict_and_inspect(content, entropy, os.path.basename(filepath))
        vt_result = ThreatIntelClient.check_virustotal_hash(sha256_hex)

        threats = []
        for match in matches:
            threats.append({
                "rule": match.rule,
                "meta": match.meta,
                "tags": match.tags,
                "strings": [s.identifier for s in match.strings] if hasattr(match, 'strings') else []
            })

        is_infected = len(threats) > 0 or ai_result["is_anomalous"] or bool(vt_result and vt_result.get("is_malicious"))

        return {
            "file_name": os.path.basename(filepath),
            "file_size": file_size,
            "sha256": sha256_hex,
            "md5": md5.hexdigest(),
            "entropy": entropy,
            "is_infected": is_infected,
            "threats": threats,
            "ai_prediction": ai_result,
            "threat_intel": vt_result
        }
