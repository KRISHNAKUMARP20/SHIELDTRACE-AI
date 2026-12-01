"""
SHIELDTRACE AI - Zero-Day Attack Predictor & Code Inspector
Extracts structural, entropy, and behavioral features from files and incoming code
to predict unknown/new attack types and provide concrete remediation steps.
"""

import re
from typing import Dict, Any, List

CODE_PATTERNS = [
    {
        "id": "REVERSE_SHELL",
        "regex": re.compile(r"(/dev/tcp/|socket\.socket\(|nc\s+-e|bash\s+-i\s+>&)", re.IGNORECASE),
        "attack_type": "Reverse Shell / C2",
        "severity": "critical",
        "weight": 45.0,
        "issue": "Detected reverse-shell or raw socket C2 connection pattern.",
        "fix": "Remove raw socket/shell redirection. Use authenticated HTTPS/TLS APIs with strict allowlisted endpoints."
    },
    {
        "id": "OBFUSCATED_EXEC",
        "regex": re.compile(r"(eval\s*\(\s*base64|exec\s*\(\s*base64|base64\.b64decode\s*\(|powershell\s+-e(nc)?\s+)", re.IGNORECASE),
        "attack_type": "Obfuscated Payload / Dropper",
        "severity": "high",
        "weight": 35.0,
        "issue": "Detected base64-encoded dynamic execution (common in zero-day droppers).",
        "fix": "Replace dynamic eval/exec of decoded payloads with explicit, static function calls and schema validation."
    },
    {
        "id": "SHELL_INJECTION",
        "regex": re.compile(r"(os\.system\s*\(|subprocess\.(Popen|run|call)\s*\(.*shell\s*=\s*True)", re.IGNORECASE),
        "attack_type": "Command Injection / RCE",
        "severity": "high",
        "weight": 30.0,
        "issue": "Detected unsafe shell command execution (shell=True or os.system).",
        "fix": "Use subprocess.run(['cmd', 'arg1'], shell=False) with a list of arguments to prevent command injection."
    },
    {
        "id": "REMOTE_PIPE_EXEC",
        "regex": re.compile(r"(curl\s+.*\|\s*(bash|sh)|wget\s+.*\|\s*(bash|sh))", re.IGNORECASE),
        "attack_type": "Remote Script Dropper",
        "severity": "high",
        "weight": 35.0,
        "issue": "Detected piping of remote unverified content directly into a shell.",
        "fix": "Download scripts to a temporary file, verify SHA-256 checksum/signature, and inspect before executing."
    },
    {
        "id": "HARDCODED_SECRET",
        "regex": re.compile(r"(api_key|secret_key|password|token)\s*=\s*['\"][A-Za-z0-9_\-]{12,}['\"]", re.IGNORECASE),
        "attack_type": "Credential Exposure",
        "severity": "medium",
        "weight": 20.0,
        "issue": "Detected potential hardcoded credential or API key in source code.",
        "fix": "Move secrets to environment variables (os.environ.get(...)) or a dedicated secrets manager."
    }
]


class AIPredictor:
    @staticmethod
    def predict_and_inspect(content: bytes, entropy: float, file_name: str = "") -> Dict[str, Any]:
        """Predicts potential zero-day attack category and inspects code for fixable issues."""
        text = content.decode("utf-8", errors="ignore")
        risk_score = 0.0
        findings: List[Dict[str, str]] = []
        predicted_types: List[str] = []

        # 1. Entropy anomaly (packed/encrypted payloads often > 7.2)
        if entropy >= 7.2:
            risk_score += 30.0
            predicted_types.append("High-Entropy Packed / Encrypted Binary")
            findings.append({
                "id": "HIGH_ENTROPY",
                "severity": "medium",
                "issue": f"High Shannon entropy ({entropy}) indicates packing, encryption, or obfuscation.",
                "fix": "Verify binary provenance and unpack/inspect in an isolated sandbox before execution."
            })

        # 2. Behavioral & code pattern inspection
        for rule in CODE_PATTERNS:
            if rule["regex"].search(text):
                risk_score += rule["weight"]
                predicted_types.append(rule["attack_type"])
                findings.append({
                    "id": rule["id"],
                    "severity": rule["severity"],
                    "issue": rule["issue"],
                    "fix": rule["fix"]
                })

        risk_score = min(100.0, round(risk_score, 2))
        primary_prediction = predicted_types[0] if predicted_types else "Benign"

        return {
            "predicted_attack_type": primary_prediction,
            "zero_day_risk_score": risk_score,
            "is_anomalous": risk_score >= 50.0,
            "code_findings_count": len(findings),
            "code_findings": findings
        }
