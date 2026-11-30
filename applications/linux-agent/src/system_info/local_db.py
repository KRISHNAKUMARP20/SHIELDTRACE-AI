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
                    threats_json TEXT,
                    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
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
            conn.commit()

    def record_scan(self, result: Dict[str, Any]):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO scan_logs (file_name, file_size, sha256, entropy, is_infected, threats_json)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                result.get("file_name", "unknown"),
                result.get("file_size", 0),
                result.get("sha256", ""),
                result.get("entropy", 0.0),
                1 if result.get("is_infected") else 0,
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

    def get_stats(self) -> Dict[str, Any]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*), SUM(is_infected) FROM scan_logs")
            total_scans, total_threats = cursor.fetchone()
            cursor.execute("SELECT COUNT(*) FROM filtered_events WHERE category != 'safe'")
            total_filtered = cursor.fetchone()[0]
            return {
                "total_scanned_files": total_scans or 0,
                "threats_detected": total_threats or 0,
                "threats_blocked_network": total_filtered or 0
            }
