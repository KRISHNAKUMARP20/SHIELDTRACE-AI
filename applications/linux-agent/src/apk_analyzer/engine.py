"""
SHIELDTRACE AI - APK Inspection Engine
Decompresses APK archives, extracts AndroidManifest.xml strings, certificate blocks,
and Dalvik Executable (classes.dex) headers without third-party binary bloat.
"""

import zipfile
import hashlib
import os
import re
from typing import Dict, Any, List

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.SYSTEM_ALERT_WINDOW"
}

class ApkAnalyzer:
    @staticmethod
    def analyze_apk(apk_path: str) -> Dict[str, Any]:
        """Performs static structure inspection of an Android APK package."""
        if not os.path.exists(apk_path):
            return {"error": "APK file not found"}

        file_size = os.path.getsize(apk_path)
        with open(apk_path, "rb") as f:
            content = f.read()

        sha256 = hashlib.sha256(content).hexdigest()

        manifest_found = False
        dex_files = []
        certificates = []
        raw_strings: List[str] = []

        try:
            with zipfile.ZipFile(apk_path, 'r') as zf:
                namelist = zf.namelist()
                for name in namelist:
                    if name == "AndroidManifest.xml":
                        manifest_found = True
                        manifest_bytes = zf.read(name)
                        # Extract UTF-8 strings from binary XML table
                        extracted = re.findall(rb'[\x20-\x7E]{4,}', manifest_bytes)
                        raw_strings.extend([s.decode('ascii', errors='ignore') for s in extracted])
                    elif name.endswith(".dex"):
                        dex_files.append(name)
                    elif name.startswith("META-INF/") and (name.endswith(".RSA") or name.endswith(".DSA") or name.endswith(".EC")):
                        certificates.append(name)

            # Detect permissions mentioned in the manifest string pool
            declared_permissions = []
            for s in raw_strings:
                if "android.permission." in s:
                    clean_perm = s.strip()
                    if clean_perm not in declared_permissions:
                        declared_permissions.append(clean_perm)

            dangerous_count = sum(1 for p in declared_permissions if p in DANGEROUS_PERMISSIONS)

            # Heuristic static risk score calculation (0.0 to 100.0)
            risk_score = 10.0
            if dangerous_count > 0:
                risk_score += min(50.0, dangerous_count * 12.0)
            if not certificates:
                risk_score += 25.0 # Unsigned or malformed
            if len(dex_files) > 2:
                risk_score += 10.0 # Multiple dex files / potential multidex dropper

            return {
                "file_name": os.path.basename(apk_path),
                "file_size": file_size,
                "sha256": sha256,
                "manifest_present": manifest_found,
                "dex_files_count": len(dex_files),
                "signing_certs": certificates,
                "declared_permissions": declared_permissions,
                "dangerous_permissions_count": dangerous_count,
                "risk_score": min(100.0, risk_score)
            }

        except zipfile.BadZipFile:
            return {"error": "Invalid or corrupted APK package", "sha256": sha256}
