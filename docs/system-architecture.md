# SHIELDTRACE AI - System Architecture

```mermaid
graph TD
    subgraph Endpoints ["Heterogeneous Client Endpoints"]
        AndroidApp["Android App (Kotlin / Compose)<br/>VPNService / Storage Access / TFLite"]
        WindowsAgent["Windows Agent (.NET 8 C#)<br/>FileSystemWatcher / WinFilter / ETW"]
        LinuxAgent["Linux Agent (Python / Rust / C)<br/>inotify / eBPF / ClamAV socket"]
        WebExtension["Chromium Extension (MV3)<br/>declarativeNetRequest / Phishing / Filter"]
    end

    subgraph EdgeProtocols ["Communication & Security Gateway"]
        NginxGateway["Reverse Proxy & TLS Termination (Nginx)"]
        WAF["Rate Limiting & mTLS / JWT Auth"]
    end

    subgraph BackendMonolith ["FastAPI Modular Monolith Core"]
        AuthModule["Auth & Device Token Engine"]
        ScanMgmt["Scan & Telemetry Ingestion"]
        ThreatMgmt["Threat Intelligence & Indicator Registry"]
        RiskEngine["Cross-Device Risk Evaluation"]
        EventBus["Internal Async Queue (Celery / Redis)"]
    end

    subgraph IntelligenceEngines ["Specialized Security & AI Engines"]
        ClamAVService["ClamAV Daemon Engine (clamd)"]
        YaraEngine["YARA Pattern Matching Engine"]
        APKStaticEngine["Androguard / Native APK Parser"]
        AIEnginePyTorch["PyTorch Threat Classifier<br/>(Malware / Phishing / Risk Scoring)"]
    end

    subgraph StorageLayer ["Persistence & State"]
        PostgresDB[("PostgreSQL 16 Relational Store<br/>Users, Devices, Scans, Threats, Logs")]
        RedisStore[("Redis 7 Cache / Token Store / PubSub")]
        MinIOStore[("MinIO / Object Store<br/>Quarantined Samples & Model Weights")]
    end

    Endpoints -->|mTLS / HTTPS / WSS| NginxGateway
    NginxGateway --> WAF
    WAF --> BackendMonolith

    BackendMonolith --> EventBus
    EventBus --> ClamAVService
    EventBus --> YaraEngine
    EventBus --> APKStaticEngine
    EventBus --> AIEnginePyTorch

    BackendMonolith --> PostgresDB
    BackendMonolith --> RedisStore
    EventBus --> MinIOStore
```

---

## 1. Architectural Style: Modular Monolith
To maximize engineering velocity, code maintainability, and operational determinism, SHIELDTRACE AI backend is architected as an **Asynchronous Modular Monolith** rather than a fragmented microservices topology:
- **Clean Boundary Isolation**: Each domain module (`authentication`, `device_management`, `scan_management`, `threat_management`, `malware_analysis`) maintains strict internal interfaces, domain models, and repositories.
- **Async Execution via Message Bus**: Long-running computational workloads (ClamAV deep scans, PyTorch embeddings, full APK static deconstruction) are dispatched via Celery tasks backed by Redis, keeping HTTP API response latency sub-50ms.
- **Graceful Degradation**: If an AI engine worker is occupied or restarting, endpoint agents fall back seamlessly to local YARA/hash lookups without terminating active endpoint surveillance.

---

## 2. Platform Component Decomposition

### 2.1 Android Client (`applications/android-app`)
- **UI Framework**: Modern declarative UI via Jetpack Compose with Material 3.
- **Architecture**: MVI / Clean Architecture (Domain, Data, Presentation layers) utilizing Kotlin Coroutines and StateFlow.
- **Security Boundaries**:
  - Local SQLite with SQLCipher for encrypted on-device telemetry.
  - Android `VpnService` for local transparent DNS loopback filtering (malicious domain blocking and adult content sinkholing).
  - Safe extraction of APK metadata via Android `PackageManager` and custom ZIP/DEX header stream parsers without requiring root privileges.
  - Android Keystore integration for hardware-backed device certificate signing.

### 2.2 Windows Agent (`applications/windows-agent`)
- **Technology**: .NET 8 (C#) native service with lightweight WPF/WinUI management tray.
- **Real-Time Monitoring**:
  - `FileSystemWatcher` & native Win32 `ReadDirectoryChangesW` hooking on targeted directories (Downloads, Desktop, AppData, Temp).
  - Background Windows Service (`ShieldTrace.AgentService`) running with LocalSystem privileges for system-wide integrity checks.
  - Integration with Windows Defender Security Center WMI provider for co-existence without AV engine conflict.
  - Windows Filtering Platform (WFP) / Named Pipe architecture for content and network filtering.

### 2.3 Linux Agent (`applications/linux-agent`)
- **Target OS**: Debian / Ubuntu / Parrot OS / Kali Linux.
- **Technology**: Python 3.11 core service with optional Rust-accelerated modules for high-throughput packet and binary hashing.
- **Detection Primitives**:
  - Direct local UNIX domain socket connection to `clamd` (`/var/run/clamav/clamd.ctl`).
  - Kernel monitoring via `inotify` / `fanotify` for file modification and access alerts.
  - Network state parsing via `/proc/net/tcp`, `/proc/net/udp`, and netfilter/iptables domain drop rules.
  - Systemd service daemonization with sandboxed unprivileged runtime privileges where feasible, elevating only for targeted packet filtering.

### 2.4 Browser Extension (`browser-extension`)
- **Standard**: Chrome Manifest V3.
- **Features**: Real-time URL threat matching, Punycode/homograph detection, phishing DOM tokenization, and `declarativeNetRequest` adult domain filtering with zero packet leakage.

### 2.5 AI & Threat Intelligence Engine (`ai-engine`)
- **Framework**: PyTorch 2.x + ONNX Runtime for deployment.
- **Specialized Models**:
  1. *Malware Feature Vector Classifier*: LightGBM & Deep Neural Network evaluating binary PE/ELF header entropy, section ratios, and API import frequencies.
  2. *Phishing Link Classifier*: DistilBERT / BiLSTM token classification trained on URL lexicon, character distribution, and lexical randomness.
  3. *Risk Prediction Engine*: Multi-factor tabular scoring aggregating device vulnerability state, unpatched CVE exposure, permission creep, and anomalous network activity.
