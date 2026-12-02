"""
SHIELDTRACE AI - Linux Security Agent & API Service
Provides an active REST interface for local scanning, real-time telemetry, and health status.
"""

import sys
import os
import time
import socket
import platform
import subprocess
import psutil
from flask import Flask, jsonify, request, send_file, Response

from scanner.engine import ScannerEngine
from scanner.ai_predictor import AIPredictor
from apk_analyzer.engine import ApkAnalyzer
from content_filter.engine import FilterEngine
from content_filter.system_blocker import SystemBlocker
from system_info.local_db import LocalDatabase
from file_monitor.download_monitor import DownloadMonitor

app = Flask("SHIELDTRACE_AGENT")
db = LocalDatabase("shieldtrace_local.db")
scanner = ScannerEngine()
apk_engine = ApkAnalyzer()
filter_engine = FilterEngine()
download_monitor = DownloadMonitor(scanner=scanner, db=db)
download_monitor.start()

@app.route("/", methods=["GET"])
def dashboard():
    dashboard_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
    return send_file(dashboard_path)

_last_net = psutil.net_io_counters()
_last_net_time = time.time()

def get_os_details():
    os_name = platform.system()
    os_version = platform.release()
    try:
        import distro
        os_name = distro.name(pretty=True) or os_name
        os_version = distro.version(pretty=True) or os_version
    except ImportError:
        pass
    return {
        "hostname": socket.gethostname(),
        "os_name": os_name,
        "os_version": os_version,
        "arch": platform.machine()
    }

@app.route("/health", methods=["GET"])
def health():
    global _last_net, _last_net_time
    now = time.time()
    cur_net = psutil.net_io_counters()
    dt = max(0.1, now - _last_net_time)
    down_kbps = round((cur_net.bytes_recv - _last_net.bytes_recv) / dt / 1024.0, 1)
    up_kbps = round((cur_net.bytes_sent - _last_net.bytes_sent) / dt / 1024.0, 1)
    _last_net = cur_net
    _last_net_time = now

    vm = psutil.virtual_memory()
    os_info = get_os_details()
    return jsonify({
        "status": "online",
        "platform": os_info["os_name"],
        "os_version": os_info["os_version"],
        "hostname": os_info["hostname"],
        "arch": os_info["arch"],
        "cpu_usage_pct": psutil.cpu_percent(interval=0.1),
        "ram_usage_pct": vm.percent,
        "ram_used_gb": round(vm.used / (1024 ** 3), 2),
        "ram_total_gb": round(vm.total / (1024 ** 3), 2),
        "net_down_kbps": max(0.0, down_kbps),
        "net_up_kbps": max(0.0, up_kbps),
        "live_monitor_active": download_monitor._running,
        "watch_dir": download_monitor.watch_dir,
        "agent_version": "1.0.0"
    })

@app.route("/api/v1/stats", methods=["GET"])
def stats():
    return jsonify(db.get_stats())

@app.route("/api/v1/history", methods=["GET"])
def history():
    return jsonify({
        "scans": db.get_recent_scans(),
        "filters": db.get_recent_filters()
    })

@app.route("/api/v1/scan/file", methods=["POST"])
def scan_file():
    payload = request.get_json(force=True)
    filepath = (payload.get("filepath") or "").strip()
    if not filepath or not os.path.exists(filepath):
        return jsonify({"error": f"Path not found: {filepath or '(empty)'}"}), 400

    try:
        if os.path.isdir(filepath):
            scanned = 0
            infected = 0
            threats = []
            for name in os.listdir(filepath):
                full_p = os.path.join(filepath, name)
                if os.path.isfile(full_p):
                    res = download_monitor.process_file(full_p)
                    scanned += 1
                    if res.get("is_infected"):
                        infected += 1
                        threats.append(res)
            return jsonify({
                "is_directory": True,
                "directory": filepath,
                "files_scanned": scanned,
                "threats_detected": infected,
                "is_infected": infected > 0,
                "threats": threats
            })

        result = download_monitor.process_file(filepath)
        return jsonify(result)
    except PermissionError:
        return jsonify({"error": f"Permission denied reading path: {filepath}"}), 403
    except Exception as e:
        return jsonify({"error": f"Scan error: {str(e)}"}), 500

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

@app.route("/api/v1/filter/system-status", methods=["GET"])
def system_filter_status():
    return jsonify({"enabled": SystemBlocker.is_enabled()})

@app.route("/api/v1/filter/system-enable", methods=["POST"])
def system_filter_enable():
    return jsonify(SystemBlocker.enable())

@app.route("/api/v1/downloads/scan-existing", methods=["POST"])
def scan_existing_downloads():
    results = download_monitor.scan_existing_downloads()
    return jsonify({
        "watch_dir": download_monitor.watch_dir,
        "quarantine_dir": download_monitor.quarantine_dir,
        "scanned_count": len(results),
        "results": results
    })

@app.route("/api/v1/scan/full-device", methods=["POST"])
def scan_full_device():
    """Step-by-step full device scan: Downloads/Folders, Installed Apps, and Network Listeners."""
    steps = []
    unwanted_items = []

    # Step 1: Scan Downloads & User Folders
    scan_dirs = [
        download_monitor.watch_dir,
        os.path.expanduser("~/Desktop"),
        os.path.expanduser("~/Documents"),
    ]
    files_scanned = 0
    infected_files = 0
    for d in scan_dirs:
        if not os.path.exists(d):
            continue
        for name in os.listdir(d):
            full_path = os.path.join(d, name)
            if os.path.isfile(full_path):
                res = download_monitor.process_file(full_path)
                files_scanned += 1
                if res.get("is_infected"):
                    infected_files += 1
                    unwanted_items.append({
                        "type": "infected_file",
                        "name": name,
                        "path": full_path,
                        "action": res.get("action", "BLOCKED"),
                        "details": res.get("ai_prediction", {}).get("predicted_attack_type", "Malware")
                    })
    steps.append({
        "step": 1,
        "name": "Downloads & User Folders Scan",
        "status": "completed",
        "files_scanned": files_scanned,
        "threats_found": infected_files
    })

    # Step 2: Installed Applications / Packages Audit
    import re
    apps_checked = 0
    suspicious_apps = 0
    suspicious_pattern = re.compile(r"(^|[-_])(keylogger|stealer|trojan|backdoor|cryptominer|ransomware)($|[-_])", re.IGNORECASE)
    try:
        out = subprocess.check_output(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5
        )
        for line in out.strip().splitlines():
            if not line:
                continue
            apps_checked += 1
            pkg = line.split("\t")[0].lower()
            if suspicious_pattern.search(pkg):
                suspicious_apps += 1
                unwanted_items.append({
                    "type": "unwanted_app",
                    "name": pkg,
                    "action": "FLAGGED",
                    "details": "Matches known malicious/unwanted package signature"
                })
    except Exception:
        pass
    steps.append({
        "step": 2,
        "name": "Installed Applications & Packages Audit",
        "status": "completed",
        "apps_checked": apps_checked,
        "unwanted_apps_found": suspicious_apps
    })

    # Step 3: Active Network Listeners Check
    listeners = 0
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN":
                listeners += 1
    except Exception:
        pass
    steps.append({
        "step": 3,
        "name": "Active Network Ports & Listeners Check",
        "status": "completed",
        "listening_ports": listeners
    })

    db.record_device_audit(apps_checked, suspicious_apps)

    return jsonify({
        "device": get_os_details(),
        "steps": steps,
        "unwanted_items_count": len(unwanted_items),
        "unwanted_items": unwanted_items
    })

@app.route("/api/v1/inspect/code", methods=["POST"])
def inspect_code():
    payload = request.get_json(force=True)
    code = payload.get("code", "")
    if not code:
        return jsonify({"error": "Code snippet required"}), 400
    raw = code.encode("utf-8", errors="ignore")
    entropy = ScannerEngine.calculate_entropy(raw)
    result = AIPredictor.predict_and_inspect(raw, entropy, "inline_snippet")
    return jsonify(result)

@app.route("/api/v1/quarantine", methods=["GET"])
def list_quarantine():
    qdir = download_monitor.quarantine_dir
    items = []
    if os.path.exists(qdir):
        for name in sorted(os.listdir(qdir)):
            full_p = os.path.join(qdir, name)
            if os.path.isfile(full_p):
                items.append({"name": name, "size_bytes": os.path.getsize(full_p)})
    return jsonify({"quarantine_dir": qdir, "items": items})

@app.route("/api/v1/quarantine/delete", methods=["POST"])
def delete_quarantine():
    name = (request.get_json(force=True).get("name") or "").strip()
    target = os.path.join(download_monitor.quarantine_dir, os.path.basename(name))
    if not name or not os.path.isfile(target):
        return jsonify({"error": "Quarantined file not found"}), 404
    os.chmod(target, 0o600)
    os.remove(target)
    return jsonify({"status": "deleted", "name": name})

@app.route("/api/v1/reports/export", methods=["GET"])
def export_report():
    import csv
    import io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Type", "Target / Name", "Status / Category", "Details / Risk", "Timestamp"])

    for s in db.get_recent_scans(limit=100):
        writer.writerow([
            "FILE_SCAN",
            s.get("file_name", ""),
            s.get("action", "ALLOWED"),
            f"Infected={s.get('is_infected')} | Entropy={s.get('entropy')} | SHA256={s.get('sha256', '')}",
            s.get("scanned_at", "")
        ])

    for f in db.get_recent_filters(limit=100):
        writer.writerow([
            "URL_FILTER",
            f.get("url", ""),
            f.get("category", "safe").upper(),
            f"Domain={f.get('domain', '')} | Risk={f.get('risk_score', 0)}",
            f.get("intercepted_at", "")
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=shieldtrace_security_report.csv"}
    )

if __name__ == "__main__":
    port = int(os.environ.get("SHIELDTRACE_PORT", "8888"))
    print("=================================================================")
    print("SHIELDTRACE AI - Linux Security Agent & API Server Starting...")
    print(f"Binding on: http://127.0.0.1:{port}")
    print("=================================================================")
    app.run(host="127.0.0.1", port=port, debug=False)
