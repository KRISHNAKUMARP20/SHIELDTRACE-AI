-- ==============================================================================
-- SHIELDTRACE AI - Master PostgreSQL Relational Database Schema
-- Version: 1.0.0
-- Standard: PostgreSQL 14+ / 16
-- ==============================================================================

-- Enable UUID extension for cryptographic identifiers
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "citext";

-- ==============================================================================
-- 1. Identity & Access Control
-- ==============================================================================

CREATE TYPE user_role AS ENUM ('admin', 'analyst', 'user');

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email CITEXT UNIQUE NOT NULL,
    hashed_password VARCHAR(255) NOT NULL,
    full_name VARCHAR(120),
    role user_role NOT NULL DEFAULT 'user',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE user_profiles (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    notify_email BOOLEAN DEFAULT TRUE,
    notify_webhook BOOLEAN DEFAULT FALSE,
    webhook_url TEXT,
    privacy_share_telemetry BOOLEAN DEFAULT FALSE,
    theme_preference VARCHAR(32) DEFAULT 'dark',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ==============================================================================
-- 2. Device Management & Permissions
-- ==============================================================================

CREATE TYPE platform_type AS ENUM ('android', 'windows', 'linux');
CREATE TYPE permission_status AS ENUM ('granted', 'denied', 'restricted');

CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_identifier VARCHAR(128) NOT NULL UNIQUE,
    hostname VARCHAR(128) NOT NULL,
    platform platform_type NOT NULL,
    os_version VARCHAR(64) NOT NULL,
    agent_version VARCHAR(32) NOT NULL,
    ip_address VARCHAR(45),
    mac_hash VARCHAR(64),
    is_online BOOLEAN DEFAULT FALSE,
    last_heartbeat_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE device_permissions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    permission_name VARCHAR(96) NOT NULL,
    status permission_status NOT NULL,
    checked_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE device_settings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
    realtime_protection_enabled BOOLEAN DEFAULT TRUE,
    network_protection_enabled BOOLEAN DEFAULT TRUE,
    adult_filter_enabled BOOLEAN DEFAULT FALSE,
    cloud_ai_verification_opt_in BOOLEAN DEFAULT FALSE,
    scheduled_scan_interval_hours INTEGER DEFAULT 24,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ==============================================================================
-- 3. Scan Sessions & Inspected Files
-- ==============================================================================

CREATE TYPE scan_type_enum AS ENUM ('quick', 'full', 'custom_path', 'apk_only');
CREATE TYPE scan_status_enum AS ENUM ('pending', 'in_progress', 'completed', 'failed', 'aborted');

CREATE TABLE scan_sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    scan_type scan_type_enum NOT NULL,
    status scan_status_enum NOT NULL DEFAULT 'pending',
    started_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITH TIME ZONE,
    total_files_scanned INTEGER DEFAULT 0,
    threats_detected INTEGER DEFAULT 0,
    scan_duration_ms BIGINT DEFAULT 0
);

CREATE TABLE scanned_files (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id UUID NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
    file_path_hash VARCHAR(64) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_size_bytes BIGINT NOT NULL,
    sha256_hash CHAR(64) NOT NULL,
    md5_hash CHAR(32) NOT NULL,
    mime_type VARCHAR(128),
    entropy_score REAL,
    is_infected BOOLEAN NOT NULL DEFAULT FALSE,
    scan_duration_ms INTEGER DEFAULT 0,
    scanned_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ==============================================================================
-- 4. Mobile & Static APK Analysis
-- ==============================================================================

CREATE TABLE installed_apps (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name VARCHAR(255) NOT NULL,
    app_name VARCHAR(255) NOT NULL,
    version_name VARCHAR(64),
    version_code BIGINT,
    installer_source VARCHAR(128),
    is_system_app BOOLEAN DEFAULT FALSE,
    first_install_time TIMESTAMP WITH TIME ZONE,
    last_update_time TIMESTAMP WITH TIME ZONE,
    inspected_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE apk_analysis (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    sha256_hash CHAR(64) UNIQUE NOT NULL,
    package_name VARCHAR(255) NOT NULL,
    app_name VARCHAR(255),
    min_sdk INTEGER,
    target_sdk INTEGER,
    declared_permissions JSONB DEFAULT '[]'::jsonb,
    dangerous_permissions_count INTEGER DEFAULT 0,
    exported_activities_count INTEGER DEFAULT 0,
    exported_receivers_count INTEGER DEFAULT 0,
    exported_services_count INTEGER DEFAULT 0,
    signing_certificate_fingerprint VARCHAR(128),
    has_debuggable_flag BOOLEAN DEFAULT FALSE,
    suspicious_strings JSONB DEFAULT '[]'::jsonb,
    risk_score REAL NOT NULL DEFAULT 0.0,
    analysis_timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ==============================================================================
-- 5. Threats, Indicators & Attack Correlation
-- ==============================================================================

CREATE TYPE threat_category_enum AS ENUM (
    'ransomware', 'trojan', 'spyware', 'adware', 'phishing', 'pup', 'exploit', 'rootkit'
);

CREATE TYPE severity_enum AS ENUM ('low', 'medium', 'high', 'critical');
CREATE TYPE detection_source_enum AS ENUM ('clamav', 'yara', 'ai_model', 'heuristic', 'ioc_match');
CREATE TYPE remediation_status_enum AS ENUM ('detected', 'quarantined', 'deleted', 'whitelisted', 'ignored');

CREATE TABLE threats (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    threat_name VARCHAR(128) NOT NULL,
    threat_category threat_category_enum NOT NULL,
    severity severity_enum NOT NULL,
    detection_source detection_source_enum NOT NULL,
    evidence_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    target_identifier VARCHAR(255) NOT NULL,
    sha256_hash CHAR(64),
    remediation_status remediation_status_enum NOT NULL DEFAULT 'detected',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE threat_indicators (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    indicator_type VARCHAR(32) NOT NULL, -- 'sha256', 'domain', 'ip', 'url'
    indicator_value TEXT NOT NULL UNIQUE,
    associated_threat_name VARCHAR(128),
    confidence_score REAL DEFAULT 1.0,
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE threat_correlations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    primary_threat_id UUID NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    correlated_threat_id UUID NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    correlation_type VARCHAR(64) NOT NULL, -- 'same_sha256', 'same_c2_ip', 'temporal_pattern'
    confidence_score REAL NOT NULL,
    detected_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ==============================================================================
-- 6. Network, Phishing, Content Filter & Alerts
-- ==============================================================================

CREATE TABLE url_analysis (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    url_hash CHAR(64) UNIQUE NOT NULL,
    url_string TEXT NOT NULL,
    domain VARCHAR(255) NOT NULL,
    is_phishing BOOLEAN DEFAULT FALSE,
    is_homograph BOOLEAN DEFAULT FALSE,
    phishing_probability REAL DEFAULT 0.0,
    lexical_features JSONB DEFAULT '{}'::jsonb,
    analyzed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE qr_analysis (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    payload_hash CHAR(64) NOT NULL,
    decoded_payload TEXT NOT NULL,
    payload_type VARCHAR(32) NOT NULL, -- 'url', 'wifi', 'vcard', 'text', 'intent'
    is_malicious BOOLEAN DEFAULT FALSE,
    verdict_notes TEXT,
    analyzed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE network_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    process_name VARCHAR(128),
    destination_ip VARCHAR(45) NOT NULL,
    destination_port INTEGER NOT NULL,
    protocol VARCHAR(16) NOT NULL,
    bytes_transferred BIGINT DEFAULT 0,
    is_suspicious BOOLEAN DEFAULT FALSE,
    event_timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE content_filter_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    domain VARCHAR(255) NOT NULL,
    category VARCHAR(64) NOT NULL, -- 'adult', 'gambling', 'malware', 'phishing'
    action_taken VARCHAR(32) NOT NULL DEFAULT 'blocked', -- 'blocked', 'warned'
    event_timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    threat_id UUID REFERENCES threats(id) ON DELETE SET NULL,
    title VARCHAR(128) NOT NULL,
    message TEXT NOT NULL,
    severity severity_enum NOT NULL,
    is_read BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE security_reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
    report_title VARCHAR(128) NOT NULL,
    report_format VARCHAR(16) NOT NULL, -- 'pdf', 'json', 'csv'
    summary_data JSONB NOT NULL,
    generated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE model_versions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    model_name VARCHAR(64) NOT NULL,
    version VARCHAR(32) NOT NULL,
    framework VARCHAR(32) NOT NULL DEFAULT 'pytorch',
    f1_score REAL,
    accuracy REAL,
    parameters_path TEXT,
    is_active BOOLEAN DEFAULT FALSE,
    deployed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ==============================================================================
-- 7. High Performance Indexes
-- ==============================================================================

CREATE INDEX idx_devices_user_id ON devices(user_id);
CREATE INDEX idx_devices_device_ident ON devices(device_identifier);
CREATE INDEX idx_scan_sessions_device ON scan_sessions(device_id);
CREATE INDEX idx_scanned_files_session ON scanned_files(session_id);
CREATE INDEX idx_scanned_files_sha256 ON scanned_files(sha256_hash);
CREATE INDEX idx_threats_device_id ON threats(device_id);
CREATE INDEX idx_threats_severity ON threats(severity);
CREATE INDEX idx_threats_created_at ON threats(created_at);
CREATE INDEX idx_threat_indicators_value ON threat_indicators(indicator_value);
CREATE INDEX idx_content_filter_domain ON content_filter_events(domain);
CREATE INDEX idx_alerts_device_read ON alerts(device_id, is_read);
