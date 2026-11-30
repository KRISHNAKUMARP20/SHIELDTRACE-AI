# SHIELDTRACE AI - Development Milestones & Verification Strategy

To guarantee software reliability and adherence to the architecture rules, SHIELDTRACE AI development is organized into 12 distinct, sequential engineering milestones.

---

## Milestone Roadmap

```mermaid
gantt
    title SHIELDTRACE AI Development Pipeline
    dateFormat  YYYY-MM-DD
    section Core Infrastructure
    M1 Repository & Architecture Docs   :done, 2026-11-30, 1d
    M2 Shared Contracts & DB Schemas    :active, 2026-12-01, 2d
    M3 Backend Core & Persistence       :2026-12-03, 4d
    section Platform Security Agents
    M4 Linux Security Agent (Parrot/Debian) :2026-12-07, 4d
    M5 APK Static Analyzer Engine      :2026-12-11, 3d
    M6 Malware & ClamAV Integration    :2026-12-14, 3d
    M7 Windows Security Agent (.NET)   :2026-12-17, 5d
    M8 Android Security App (Compose)  :2026-12-22, 5d
    section Intelligence & Web
    M9 Content & Phishing Filter Engine:2026-12-27, 4d
    M10 AI Threat Intelligence Engine   :2026-12-31, 5d
    M11 Web Admin Dashboard (React/TS)  :2027-01-05, 4d
    M12 Packaging, Installers & E2E Verification :2027-01-09, 4d
```

---

## Detailed Milestone Execution Criteria

### Stage 1: Repository, Architecture & Verification (Current)
- **Deliverables**: Monorepository directory tree, complete architecture guides, permission models, threat model, database design, and environment configuration.
- **Completion Condition**: Structure fully passes linting and file layout validation checks without missing paths or conflicting imports.

### Stage 2: Database Architecture & Shared API Contracts
- **Deliverables**: PostgreSQL DDL schemas, Alembic migrations, Pydantic schemas, and typed JSON event contracts (`shared/api-contracts/`, `shared/event-schemas/`).
- **Completion Condition**: PostgreSQL container runs, migrations execute cleanly up and down, and models enforce referential integrity.

### Stage 3: Modular Monolith Backend (FastAPI Core)
- **Deliverables**: Authentication (JWT + Refresh), Device Management, Scan Management, and Alert endpoints.
- **Completion Condition**: Unit and integration test suite passes (`pytest backend/tests`), authenticating test agents and recording device telemetry.

### Stage 4: Linux Security Agent
- **Deliverables**: Python Linux daemon with `inotify` file tracking, `/proc` network monitoring, and system info collection.
- **Completion Condition**: Successfully captures real file creation events and socket changes on local machine (Linux/Parrot OS environment) without crash.

### Stage 5: APK Static Analysis Engine
- **Deliverables**: Python/Rust APK decompressor and parser (`AndroidManifest.xml` decoder, permission extraction, certificate extraction, DEX opcode string extraction).
- **Completion Condition**: Ingests real standard APK sample (and benign sample), extracts exact package identifier, dangerous permissions, and certificates accurately.

### Stage 6: Real Malware Detection Integration
- **Deliverables**: Local ClamAV daemon socket connector (`clamd`), YARA rule compiler, and file hashing module (MD5, SHA-1, SHA-256, SSDEEP).
- **Completion Condition**: Scans standard benign files (returning CLEAN) and standard EICAR test string (returning real positive detection `Eicar-Signature`), recording exact evidence in the database.

### Stage 7: Windows Security Agent
- **Deliverables**: .NET 8 solution with C# worker service, `FileSystemWatcher`, Win32 API adapters, and local scanning bridge.
- **Completion Condition**: Compiles with `dotnet build`, captures local folder operations, and executes hash-based threat verification.

### Stage 8: Android Security Application
- **Deliverables**: Kotlin + Jetpack Compose app with MVVM/MVI, Room database, OkHttp/Retrofit network client, and local `VpnService` DNS loopback.
- **Completion Condition**: Gradle project builds cleanly (`./gradlew assembleDebug`), runs on Android emulator/device, and performs real Scoped Storage file scanning.

### Stage 9: Adult Content & Phishing Defense Engine
- **Deliverables**: Blocklist manager with Trie-based fast domain lookup, Punycode decoder, and Chromium Manifest V3 browser extension.
- **Completion Condition**: Successfully intercepts test phishing domains and adult domain lists at network/DNS level.

### Stage 10: PyTorch AI Threat Classification & Risk Engine
- **Deliverables**: Preprocessing pipeline, PyTorch model definitions for binary PE/DEX feature classification, DistilBERT phishing tokenizer, and ONNX export.
- **Completion Condition**: Model achieves >95% accuracy on validation dataset and exports to ONNX for fast (<10ms) edge/server inference.

### Stage 11: Web Administration Dashboard
- **Deliverables**: React 18 + TypeScript + Tailwind CSS / Vite administration portal with real-time WebSocket alert updates.
- **Completion Condition**: Displays live connected devices, real scan logs, active threats, and downloadable PDF/CSV incident reports.

### Stage 12: Production Packaging & End-to-End Hardening
- **Deliverables**: Linux `.deb` / systemd unit, Windows MSI installer, Android signed APK, and Docker Compose orchestration.
- **Completion Condition**: End-to-end integration test passes across all platforms with zero mock responses.
