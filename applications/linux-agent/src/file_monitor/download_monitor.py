"""
SHIELDTRACE AI - Real-Time Download & Folder Monitor
Watches ~/Downloads for completed downloads:
- Skips active browser temp files (.crdownload, .part, .tmp)
- Scans completed files automatically
- CLEAN -> ALLOWED
- INFECTED -> BLOCKED (Quarantined to ~/.shieldtrace_quarantine with 0000 permissions)
"""

import os
import shutil
import threading
import time
from typing import Dict, Any, List, Set

from scanner.engine import ScannerEngine
from apk_analyzer.engine import ApkAnalyzer

TEMP_EXTENSIONS = (".crdownload", ".part", ".tmp", ".download")


class DownloadMonitor:
    def __init__(self, scanner, db, watch_dir: str = None, quarantine_dir: str = None):
        self.scanner = scanner
        self.db = db
        self.watch_dir = watch_dir or os.environ.get("SHIELDTRACE_WATCH_DIR") or os.path.expanduser("~/Downloads")
        self.quarantine_dir = quarantine_dir or os.environ.get("SHIELDTRACE_QUARANTINE_DIR") or os.path.abspath(".shieldtrace_quarantine")
        try:
            os.makedirs(self.watch_dir, exist_ok=True)
        except OSError:
            pass
        os.makedirs(self.quarantine_dir, exist_ok=True)

        self._seen_files: Set[str] = set()
        self._running = False
        self._thread = None
        self._lock = threading.Lock()

        # Seed initial files so we don't re-scan everything every second on startup
        self._seed_existing()

    def _seed_existing(self):
        if os.path.exists(self.watch_dir):
            for name in os.listdir(self.watch_dir):
                full_path = os.path.join(self.watch_dir, name)
                if os.path.isfile(full_path):
                    self._seen_files.add(full_path)

    def _quarantine_file(self, filepath: str) -> str:
        """Moves infected file to quarantine and strips execute/read permissions."""
        filename = os.path.basename(filepath)
        dest = os.path.join(self.quarantine_dir, f"{int(time.time())}_{filename}.quarantine")
        shutil.move(filepath, dest)
        try:
            os.chmod(dest, 0o000)
        except OSError:
            pass
        return dest

    def process_file(self, filepath: str) -> Dict[str, Any]:
        """Scans a file (and APK metadata if .apk) and enforces ALLOW or BLOCK (Quarantine)."""
        if not os.path.isfile(filepath):
            return {"error": "Not a file", "filepath": filepath}

        result = self.scanner.scan_file(filepath)
        if filepath.lower().endswith(".apk"):
            apk_info = ApkAnalyzer.analyze_apk(filepath)
            result["apk_analysis"] = apk_info
            if apk_info.get("risk_score", 0.0) >= 70.0:
                result["is_infected"] = True

        if result.get("is_infected"):
            quarantine_path = self._quarantine_file(filepath)
            result["action"] = "BLOCKED"
            result["quarantine_path"] = quarantine_path
        else:
            result["action"] = "ALLOWED"

        self.db.record_scan(result)
        return result

    def scan_existing_downloads(self) -> List[Dict[str, Any]]:
        """Scans all already-downloaded files currently in ~/Downloads."""
        results = []
        if not os.path.exists(self.watch_dir):
            return results

        for name in sorted(os.listdir(self.watch_dir)):
            if name.endswith(TEMP_EXTENSIONS):
                continue
            full_path = os.path.join(self.watch_dir, name)
            if os.path.isfile(full_path):
                with self._lock:
                    res = self.process_file(full_path)
                    self._seen_files.add(full_path)
                    results.append(res)
        return results

    def _watch_loop(self):
        """Background loop polling for newly completed downloads."""
        pending_sizes: Dict[str, int] = {}

        while self._running:
            try:
                if os.path.exists(self.watch_dir):
                    for name in os.listdir(self.watch_dir):
                        if name.endswith(TEMP_EXTENSIONS):
                            continue
                        full_path = os.path.join(self.watch_dir, name)
                        if not os.path.isfile(full_path):
                            continue
                        if full_path in self._seen_files:
                            continue

                        # Wait until file size stabilizes (download finished)
                        try:
                            size = os.path.getsize(full_path)
                        except OSError:
                            continue

                        if full_path not in pending_sizes:
                            pending_sizes[full_path] = size
                        elif pending_sizes[full_path] == size:
                            # Size is stable -> download complete, scan now
                            pending_sizes.pop(full_path, None)
                            with self._lock:
                                self.process_file(full_path)
                                self._seen_files.add(full_path)
                        else:
                            pending_sizes[full_path] = size
            except Exception:
                pass

            time.sleep(2)

    def start(self):
        if not self._running:
            self._running = True
            self._thread = threading.Thread(target=self._watch_loop, daemon=True)
            self._thread.start()

    def stop(self):
        self._running = False
