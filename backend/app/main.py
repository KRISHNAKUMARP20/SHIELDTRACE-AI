"""
SHIELDTRACE AI - Central Backend API (Modular Monolith)
Implements device registration, scan sessions, and threat ingestion
matching shared/api-contracts/openapi.yaml.
"""

import os
import uuid
import sqlite3
from datetime import datetime, timezone
from flask import Flask, jsonify, request

app = Flask("SHIELDTRACE_BACKEND")
DB_PATH = os.environ.get("BACKEND_DB_PATH", "shieldtrace_central.db")


def _init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                device_identifier TEXT UNIQUE NOT NULL,
                hostname TEXT NOT NULL,
                platform TEXT NOT NULL,
                os_version TEXT NOT NULL,
                agent_version TEXT NOT NULL,
                registered_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS threats (
                id TEXT PRIMARY KEY,
                device_identifier TEXT NOT NULL,
                threat_name TEXT NOT NULL,
                threat_category TEXT NOT NULL,
                severity TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.commit()


_init_db()


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "shieldtrace-central-backend", "version": "1.0.0"})


@app.route("/v1/devices/register", methods=["POST"])
def register_device():
    data = request.get_json(force=True)
    required = ("device_identifier", "hostname", "platform", "os_version", "agent_version")
    if not all(k in data for k in required):
        return jsonify({"error": "Missing required device fields"}), 400

    dev_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO devices
            (id, device_identifier, hostname, platform, os_version, agent_version, registered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (dev_id, data["device_identifier"], data["hostname"], data["platform"], data["os_version"], data["agent_version"], now)
        )
        conn.commit()
    return jsonify({"device_id": dev_id, "status": "registered"}), 200


@app.route("/v1/threats/report", methods=["POST"])
def report_threat():
    data = request.get_json(force=True)
    threat_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO threats (id, device_identifier, threat_name, threat_category, severity, sha256_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                threat_id,
                data.get("device_identifier", "unknown"),
                data.get("threat_name", "Unknown"),
                data.get("threat_category", "trojan"),
                data.get("severity", "high"),
                data.get("sha256_hash", ""),
                now
            )
        )
        conn.commit()
    return jsonify({"threat_id": threat_id, "status": "recorded"}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
