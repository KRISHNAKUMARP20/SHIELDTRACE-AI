"""
SHIELDTRACE AI - Linux Security Agent & API Service
Provides an active REST interface for local scanning, real-time telemetry, and health status.
"""

import sys
import os
import psutil
from flask import Flask, jsonify, request

from scanner.engine import ScannerEngine
from apk_analyzer.engine import ApkAnalyzer
from content_filter.engine import FilterEngine
from system_info.local_db import LocalDatabase

app = Flask("SHIELDTRACE_AGENT")
db = LocalDatabase("shieldtrace_local.db")
scanner = ScannerEngine()
apk_engine = ApkAnalyzer()
filter_engine = FilterEngine()

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "platform": "linux",
        "cpu_usage_pct": psutil.cpu_percent(interval=None),
        "ram_usage_pct": psutil.virtual_memory().percent,
        "agent_version": "1.0.0"
    })

@app.route("/api/v1/stats", methods=["GET"])
def stats():
    return jsonify(db.get_stats())

@app.route("/api/v1/scan/file", methods=["POST"])
def scan_file():
    payload = request.get_json(force=True)
    filepath = payload.get("filepath")
    if not filepath or not os.path.exists(filepath):
        return jsonify({"error": "Valid filepath required"}), 400

    result = scanner.scan_file(filepath)
    db.record_scan(result)
    return jsonify(result)

@app.route("/api/v1/scan/apk", methods=["POST"])
def scan_apk():
    payload = request.get_json(force=True)
    apk_path = payload.get("apk_path")
    if not apk_path or not os.path.exists(apk_path):
        return jsonify({"error": "Valid apk_path required"}), 400

    result = apk_engine.analyze_apk(apk_path)
    return jsonify(result)

@app.route("/api/v1/filter/url", methods=["POST"])
def filter_url():
    payload = request.get_json(force=True)
    url = payload.get("url")
    if not url:
        return jsonify({"error": "Valid URL required"}), 400

    result = filter_engine.inspect_url(url)
    db.record_filter_event(result)
    return jsonify(result)

if __name__ == "__main__":
    port = int(os.environ.get("SHIELDTRACE_PORT", "8888"))
    print("=================================================================")
    print("SHIELDTRACE AI - Linux Security Agent & API Server Starting...")
    print(f"Binding on: http://127.0.0.1:{port}")
    print("=================================================================")
    app.run(host="127.0.0.1", port=port, debug=False)
