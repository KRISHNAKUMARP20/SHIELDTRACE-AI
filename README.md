# SHIELDTRACE AI

> **Next-Generation Real AI-Powered Cybersecurity Platform for Android, Windows, and Linux**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Architecture](https://img.shields.io/badge/Architecture-Modular_Monolith-emerald.svg)](docs/system-architecture.md)
[![Verification](https://img.shields.io/badge/Status-Architecture_Reviewed-success.svg)](docs/testing-strategy.md)

---

## 1. Project Overview
SHIELDTRACE AI is an enterprise-grade endpoint security, vulnerability scanning, and threat intelligence system. Built without synthetic mocks or simulated scan delays, it provides genuine evidence-based endpoint defense across:
- **Android**: Scoped storage file scans, non-root APK package inspection, and transparent DNS loopback protection via `VpnService`.
- **Windows**: Windows Background Service (`LocalSystem`), Win32 I/O file monitoring, and Windows Filtering Platform network enforcement.
- **Linux / Parrot OS**: Real-time `inotify` kernel monitoring, UNIX domain socket ClamAV daemon integration, and network connection auditing.
- **Backend & AI Engine**: FastAPI modular monolith, PostgreSQL 16 persistence, Redis event broker, and PyTorch multi-head threat classifier.

---

## 2. Monorepo Directory Architecture
```
SHIELDTRACE-AI/
├── applications/
│   ├── android-app/       # Kotlin + Jetpack Compose Android Client
│   ├── windows-agent/     # .NET 8 (C#) Native Background Service & UI
│   └── linux-agent/       # Python 3.11 + Rust Linux/Parrot OS Daemon
├── ai-engine/             # PyTorch Threat Classifiers & Feature Extractors
├── backend/               # FastAPI Modular Monolith (Async Core)
├── browser-extension/     # Chromium MV3 Content & Phishing Filter
├── database/              # PostgreSQL 16 Schemas, Migrations & Seeds
├── docs/                  # System Architecture, Threat Models & OS Limitations
├── infrastructure/        # Docker, Nginx, Prometheus & Monitoring
├── security-engines/      # ClamAV, YARA, APK Parser & Domain Sinkhole
├── shared/                # Canonical API OpenAPI & JSON Event Schemas
├── web-dashboard/         # React + TypeScript + Vite Management Console
└── tests/                 # Unit, Integration & End-to-End Test Matrix
```

---

## 3. Technology Stack
- **Backend**: Python 3.11, FastAPI, SQLAlchemy 2 (asyncpg), Alembic, Pydantic v2
- **Persistence**: PostgreSQL 16, Redis 7, MinIO
- **AI / ML**: PyTorch, ONNX Runtime, LightGBM, HuggingFace Tokenizers
- **Security Primitives**: ClamAV (`clamd`), YARA, Androguard, Linux `inotify`, Win32 `ReadDirectoryChangesW`
- **Clients**:
  - Android: Kotlin 1.9+, Jetpack Compose, Material 3, Room, OkHttp
  - Windows: C# / .NET 8, WPF / WinUI 3
  - Linux: Python 3.11, systemd, `inotify`

---

## 4. Setup & Initialization
```bash
# 1. Clone repository & configure environment
cp .env.example .env

# 2. Launch supporting data stores and ClamAV daemon
make up

# 3. Verify services
docker compose ps
```

Detailed architectural blueprints, threat modeling, and permission guidelines are available under [`docs/`](docs/).
