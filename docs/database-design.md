# SHIELDTRACE AI - Database Design Specification

The SHIELDTRACE AI persistence layer is engineered on **PostgreSQL 16** with strong referential integrity, normalized schemas, high-efficiency indexing, and support for JSONB payloads for dynamic threat indicators.

---

## 1. Entity Relationship Overview

```mermaid
erDiagram
    USERS ||--o{ DEVICES : owns
    USERS ||--o{ USER_PROFILES : has
    DEVICES ||--o{ DEVICE_PERMISSIONS : reports
    DEVICES ||--o{ DEVICE_SETTINGS : configures
    DEVICES ||--o{ SCAN_SESSIONS : executes
    DEVICES ||--o{ INSTALLED_APPS : inventories
    DEVICES ||--o{ NETWORK_EVENTS : logs
    DEVICES ||--o{ CONTENT_FILTER_EVENTS : intercepts
    DEVICES ||--o{ ALERTS : triggers

    SCAN_SESSIONS ||--o{ SCANNED_FILES : records
    SCANNED_FILES ||--o{ THREATS : detects
    INSTALLED_APPS ||--o{ APK_ANALYSIS : inspects
    APK_ANALYSIS ||--o{ THREATS : generates

    THREATS ||--o{ THREAT_INDICATORS : references
    THREATS ||--o{ THREAT_CORRELATIONS : associates
    THREATS ||--o{ ALERTS : generates

    USERS ||--o{ SECURITY_REPORTS : downloads
    MODEL_VERSIONS ||--o{ THREATS : evaluates
```

---

## 2. Core Relational Entities Specification

### 2.1 Users & Authentication (`users`, `user_profiles`)
- `users`: Primary identity store containing `id` (UUIDv4), `email` (citext, unique), `hashed_password` (argon2id), `role` (enum: `admin`, `analyst`, `user`), `is_active` (boolean), `created_at`, `updated_at`.
- `user_profiles`: Preference store for theme, notification dispatch channels (email, webhook, SMS), MFA secret (encrypted), and privacy opt-in flags.

### 2.2 Device Inventory (`devices`, `device_permissions`, `device_settings`)
- `devices`: Registered endpoints. Columns: `id` (UUIDv4), `user_id` (FK to `users.id`), `device_identifier` (hardware GUID / Android ID hash), `hostname`, `platform` (enum: `android`, `windows`, `linux`), `os_version`, `agent_version`, `ip_address`, `mac_hash`, `is_online`, `last_heartbeat_at`, `created_at`.
- `device_permissions`: Explicit telemetry log of granted permissions per device. Columns: `id`, `device_id` (FK), `permission_name` (e.g. `MANAGE_EXTERNAL_STORAGE`, `WFP_MONITOR`, `INOTIFY_CAPABLE`), `status` (enum: `granted`, `denied`, `restricted`), `checked_at`.
- `device_settings`: Per-device configuration overrides (real-time protection toggles, scan frequency, DNS sinkhole state, alert thresholds).

### 2.3 Scans & File Integrity (`scan_sessions`, `scanned_files`)
- `scan_sessions`: Encapsulates an on-demand or periodic scan. Columns: `id` (UUIDv4), `device_id` (FK), `scan_type` (enum: `quick`, `full`, `custom_path`, `apk_only`), `status` (enum: `pending`, `in_progress`, `completed`, `failed`, `aborted`), `started_at`, `completed_at`, `total_files_scanned`, `threats_detected`.
- `scanned_files`: High-resolution telemetry for every inspected file. Columns: `id` (UUIDv4), `session_id` (FK to `scan_sessions.id`), `file_path_hash` (SHA-256 of path to prevent path traversal information leak), `file_name`, `file_size_bytes`, `sha256_hash` (CHAR(64)), `md5_hash` (CHAR(32)), `mime_type`, `entropy_score` (FLOAT), `is_infected` (boolean), `scan_duration_ms`.

### 2.4 Mobile Analysis (`installed_apps`, `apk_analysis`)
- `installed_apps`: Application inventory discovered on Android/Linux endpoints. Columns: `id`, `device_id` (FK), `package_name`, `app_name`, `version_name`, `version_code`, `installer_source` (e.g. `com.android.vending`, `sideload`), `is_system_app` (boolean), `first_install_time`, `last_update_time`.
- `apk_analysis`: Deep static deconstruction data. Columns: `id` (UUIDv4), `sha256_hash` (FK to threats/scanned_files), `min_sdk`, `target_sdk`, `declared_permissions` (JSONB array), `dangerous_permissions_count`, `exported_activities_count`, `exported_receivers_count`, `exported_services_count`, `signing_certificate_fingerprint`, `has_debuggable_flag` (boolean), `suspicious_strings` (JSONB array), `risk_score` (FLOAT: 0.0 to 100.0).

### 2.5 Threats & Indicators of Compromise (`threats`, `threat_indicators`, `threat_correlations`)
- `threats`: Primary incident records. Columns: `id` (UUIDv4), `device_id` (FK), `threat_name`, `threat_category` (enum: `ransomware`, `trojan`, `spyware`, `adware`, `phishing`, `pup`, `exploit`), `severity` (enum: `low`, `medium`, `high`, `critical`), `detection_source` (enum: `clamav`, `yara`, `ai_model`, `heuristic`, `ioc_match`), `evidence_summary` (JSONB), `remediation_status` (enum: `detected`, `quarantined`, `deleted`, `whitelisted`, `ignored`), `created_at`.
- `threat_indicators`: Global threat intelligence database containing known IoCs (hashes, URLs, IP addresses, domains) mapped with MITRE ATT&CK techniques.
- `threat_correlations`: Links multiple threat events across different devices sharing identical IoCs, attack infrastructure, or temporal proximity.

### 2.6 Network, Phishing, Content & AI Records
- `url_analysis`: URL destination, domain creation age, registrar, SSL validity, Punycode detection, NLP phishing score.
- `qr_analysis`: QR matrix payload raw content hash, decoded schema (URL, vCard, WiFi config), safety classification.
- `network_events`: Permitted connection telemetry (destination IP, remote port, protocol, process executable hash, byte count).
- `content_filter_events`: Blocked adult or malicious domain requests intercepted via DNS sinkhole or browser extension.
- `alerts`: Notification dispatch events (Web UI badge, email, webhook) with acknowledgement tracking.
- `model_versions`: Registry tracking active PyTorch / ONNX model artifacts, validation metrics (F1-score, AUC-ROC), and inference latencies.
