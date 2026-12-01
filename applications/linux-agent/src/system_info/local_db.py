"""
SHIELDTRACE AI - SQLite Local Persistence Engine
Stores real scan history, identified threats, and telemetry events locally on the agent.
"""

import sqlite3
import os
import json
from typing import Dict, Any, List

class LocalDatabase:
    def __init__(self, db_path: str = "shieldtrace_agent.sqlite3"):
        self.db_path = db_path
        self._init_tables()

    def _get_connection(self):
        return sqlite3.connect(self.db_path)

    def _init_tables(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_name TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    entropy REAL,
                    is_infected INTEGER NOT NULL,
                    action TEXT DEFAULT 'ALLOWED',
                    threats_json TEXT,
                    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            try:
                cursor.execute("ALTER TABLE scan_logs ADD COLUMN action TEXT DEFAULT 'ALLOWED'")
            except sqlite3.OperationalError:
                pass
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS filtered_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    category TEXT NOT NULL,
                    risk_score REAL,
                    intercepted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS device_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    items_checked INTEGER NOT NULL,
                    unwanted_found INTEGER NOT NULL,
                    audited_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            conn.commit()

    def record_scan(self, result: Dict[str, Any]):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            action = result.get("action") or ("BLOCKED" if result.get("is_infected") else "ALLOWED")
            cursor.execute("""
                INSERT INTO scan_logs (file_name, file_size, sha256, entropy, is_infected, action, threats_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                result.get("file_name", "unknown"),
                result.get("file_size", 0),
                result.get("sha256", ""),
                result.get("entropy", 0.0),
                1 if result.get("is_infected") else 0,
                action,
                json.dumps(result.get("threats", []))
            ))
            conn.commit()

    def record_filter_event(self, event: Dict[str, Any]):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            category = "adult" if event.get("is_adult_blocked") else ("phishing" if event.get("is_phishing") else "safe")
            cursor.execute("""
                INSERT INTO filtered_events (url, domain, category, risk_score)
                VALUES (?, ?, ?, ?)
            """, (
                event.get("url", ""),
                event.get("domain", ""),
                category,
                event.get("phishing_risk_score", 0.0)
            ))
            conn.commit()

    def record_device_audit(self, items_checked: int, unwanted_found: int):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO device_audit_logs (items_checked, unwanted_found) VALUES (?, ?)",
                (items_checked, unwanted_found)
            )
            conn.commit()

    def get_stats(self) -> Dict[str, Any]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*), SUM(is_infected) FROM scan_logs")
            total_scans, total_threats = cursor.fetchone()
            cursor.execute("SELECT SUM(items_checked), SUM(unwanted_found) FROM device_audit_logs")
            audit_items, audit_unwanted = cursor.fetchone()
            cursor.execute("SELECT COUNT(*), SUM(CASE WHEN category != 'safe' THEN 1 ELSE 0 END) FROM filtered_events")
            total_urls, total_filtered = cursor.fetchone()
            return {
                "total_scanned_files": (total_scans or 0) + (audit_items or 0) + (total_urls or 0),
                "threats_detected": (total_threats or 0) + (audit_unwanted or 0),
                "threats_blocked_network": total_filtered or 0
            }

    def get_recent_scans(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, file_name, file_size, sha256, entropy, is_infected, action, threats_json, scanned_at
                FROM scan_logs ORDER BY id DESC LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
            return [
                {
                    "id": r[0],
                    "file_name": r[1],
                    "file_size": r[2],
                    "sha256": r[3],
                    "entropy": r[4],
                    "is_infected": bool(r[5]),
                    "action": r[6] or ("BLOCKED" if r[5] else "ALLOWED"),
                    "threats": json.loads(r[7]) if r[7] else [],
                    "scanned_at": r[8],
                }
                for r in rows
            ]

    def get_recent_filters(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, url, domain, category, risk_score, intercepted_at
                FROM filtered_events ORDER BY id DESC LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
            return [
                {
                    "id": r[0],
                    "url": r[1],
                    "domain": r[2],
                    "category": r[3],
                    "risk_score": r[4],
                    "intercepted_at": r[5],
                }
                for r in rows
            ]
