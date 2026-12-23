# SYMPACT Implementation Audit

Audit date: 2026-12-23
Auditor: Development team (automated review of commit 200974c)

---

## 1. Existing Architecture

SYMPACT follows a privilege-separated architecture:

```
┌───────────────────────────────────────────────────────────────┐
│  User session                                                  │
│  ┌──────────────────┐  ┌──────────────────┐                   │
│  │ Desktop Agent     │  │ CLI Client       │                   │
│  │ (PySide6 tray)    │  │ service.client   │                   │
│  └────────┬─────────┘  └────────┬─────────┘                   │
│           │  IPC (pipe/socket)  │                               │
├───────────┼─────────────────────┼─────────────────────────────┤
│  Privileged service (root / SYSTEM)                            │
│  ┌────────┴─────────────────────┴─────────┐                   │
│  │            ServiceCore                  │                   │
│  │  ┌─────────┐ ┌──────────┐ ┌──────────┐│                   │
│  │  │ Monitor │ │ Evaluate │ │ Enforce  ││                   │
│  │  └────┬────┘ └────┬─────┘ └────┬─────┘│                   │
│  │       │           │            │       │                   │
│  │  ┌────┴────┐ ┌────┴─────┐ ┌───┴─────┐│                   │
│  │  │ Devices │ │ Risk     │ │ Audit   ││                   │
│  │  │ (Linux/ │ │ Engine   │ │ Log     ││                   │
│  │  │  Win)   │ │          │ │ (HMAC)  ││                   │
│  │  └─────────┘ └──────────┘ └─────────┘│                   │
│  └────────────────────────────────────────┘                   │
│                                                                │
│  ┌────────────────────────┐                                    │
│  │ Timing Detector        │                                    │
│  │ (runs in agent session)│                                    │
│  └────────────────────────┘                                    │
└───────────────────────────────────────────────────────────────┘
```

### Core modules

| Module | Purpose | Status |
|--------|---------|--------|
| `analyzer/usb_identity.py` | USB device enumeration via PyUSB | Functional |
| `analyzer/baseline.py` | Trust registry (v2 format with identity tuples) | Functional |
| `analyzer/risk_engine.py` | Weighted boolean risk scoring | Functional |
| `analyzer/evaluate.py` | Unified device evaluation combining identity, crypto, risk | Functional |
| `analyzer/crypto_auth.py` | ECDSA P-256 challenge-response authentication | Functional |
| `analyzer/audit_log.py` | Hash-chained, HMAC-protected audit log with syslog mirroring | Functional |
| `analyzer/monitor.py` | Live hotplug monitor with event-driven assessment | Functional |
| `analyzer/trust_manager.py` | Legacy interactive CLI trust manager | Functional (superseded by service) |
| `analyzer/enforce.py` | Enforcement CLI (bootstrap, recover, spike) | Functional |
| `analyzer/enforcement/linux.py` | Linux sysfs USB authorization | Functional |
| `analyzer/enforcement/windows.py` | Windows Device Installation Restriction policy | Functional |
| `analyzer/timing/detector.py` | Rule-based keystroke injection detector (USBlock + burst) | Functional |
| `analyzer/timing/sources.py` | Per-device keystroke sources (Raw Input / evdev) | Functional |
| `analyzer/timing/watch.py` | Runtime keystroke watcher with lock-screen response | Functional |
| `analyzer/service/core.py` | Privileged service core (owns registry, enforcement, audit) | Functional |
| `analyzer/service/protocol.py` | JSON-line IPC message framing | Functional |
| `analyzer/service/client.py` | IPC client and CLI | Functional |
| `analyzer/service/main.py` | Service entry point | Functional |
| `analyzer/service/ipc_unix.py` | Unix domain socket IPC with SO_PEERCRED | Functional |
| `analyzer/service/ipc_windows.py` | Named pipe IPC with token impersonation | Functional |
| `analyzer/agent/app.py` | PySide6 desktop tray agent | Functional |
| `analyzer/agent/dialog.py` | Hardened approval dialog | Functional |
| `analyzer/enroll.py` | Device cryptographic enrollment CLI | Functional |
| `analyzer/paths.py` | Data directory resolution | Functional |
| `analyzer/run_analysis.py` | One-shot USB scan with interactive approval | Functional |
| `controller.py` | Raspberry Pi Pico serial state control | Functional |
| `eval/` | Evaluation payloads and measurement scripts | Functional |

---

## 2. Implemented Features (Fully Functional)

1. **USB device identity analysis** using PyUSB (Linux) and CfgMgr32 (Windows)
2. **Trust registry** with identity tuples (VID, PID, bcdDevice, serial, interfaces, port)
3. **Registry migration** from v1 (VID:PID fingerprint) to v2 (full tuple)
4. **Risk engine** with weighted boolean evidence scoring (7 indicators, 0-100 scale)
5. **Cryptographic device authentication** (ECDSA P-256 challenge-response)
6. **Device enrollment** with proof-of-possession verification
7. **Tamper-evident audit log** (hash-chained JSONL with HMAC, syslog mirroring)
8. **Audit log verification** (`python -m analyzer.audit_log verify`)
9. **Live hotplug monitoring** (udev event-driven on Linux, polling on Windows)
10. **Pre-driver enforcement** (Linux sysfs authorization, Windows installation policy)
11. **Duplicate identity detection** (same VID/PID/serial on multiple ports)
12. **Composite interface warnings** (HID + storage/CDC/wireless flagged)
13. **Keystroke timing detection** (USBlock fast-run rule + burst rule)
14. **Per-device keystroke attribution** (Raw Input on Windows, evdev on Linux)
15. **Privileged service** with IPC-authenticated approval workflow
16. **Desktop agent** (PySide6 tray icon with hardened approval dialog)
17. **6-digit code approval** with regeneration, lockout, timeout
18. **Lock-screen response** to typing anomalies
19. **Service-initiated device containment** (revoke + disable)
20. **Evaluation framework** with Digispark and Pico counter payloads

---

## 3. Incomplete Features / Gaps

1. **No web dashboard** — All interaction is through CLI or the PySide6 desktop agent. No centralized monitoring, analytics or reporting interface.
2. **No ML-based behavioural analysis** — The timing detector uses fixed threshold rules only. No device-specific behavioural profiling, no anomaly scoring beyond binary alarm.
3. **No cloud threat intelligence** — Risk assessment is entirely local. No integration with external reputation sources or threat feeds.
4. **No WebSocket/real-time event streaming** — No mechanism for a web frontend to receive live security events.
5. **No REST/HTTP API** — The service exposes only a local IPC socket/pipe. No HTTP endpoints for dashboard consumption.
6. **No authentication/RBAC for web access** — The IPC uses OS-level peer credentials. No web-compatible authentication.
7. **No historical analytics** — The audit log is append-only JSONL. No queryable database, no time-series analytics, no aggregation.
8. **No reporting/export** — Only raw JSON scan reports. No formatted security reports or CSV/JSON exports.
9. **Limited feature extraction** — Timing data is used for binary alarm only; no statistical features (mean, stddev, percentiles) are extracted or stored.
10. **No model lifecycle management** — No infrastructure for training, versioning or deploying ML models.

---

## 4. Components That Must Be Reused

These are well-tested, security-critical components. The dashboard and ML extensions must integrate with them, not replace them.

| Component | Reuse requirement |
|-----------|-------------------|
| `analyzer/risk_engine.py` | Extend `RISK_WEIGHTS` and `calculate_risk()` for new evidence types (ML anomaly, intelligence) |
| `analyzer/evaluate.py` | Extend `evaluate_device()` with `extra_evidence` for ML scores |
| `analyzer/audit_log.py` | All new events must flow through `append_event()` |
| `analyzer/baseline.py` | All trust decisions must use `approve_device()` / `revoke_device()` |
| `analyzer/crypto_auth.py` | Crypto authentication results feed into evaluation unchanged |
| `analyzer/service/core.py` | Dashboard reads state from the service, never from files directly |
| `analyzer/timing/detector.py` | ML layer extends this; rule-based detection continues as-is |
| `analyzer/enforcement/` | All enforcement goes through the existing enforcer interface |
| `analyzer/paths.py` | All data paths use `data_dir()` |
| `analyzer/devices/base.py` | `DeviceEvent` and `DeviceSource` interfaces for all device I/O |

---

## 5. Components That Require Modification

| Component | Modification |
|-----------|-------------|
| `analyzer/risk_engine.py` | Add weight entries for `ml_anomaly_detected` and `threat_intel_flagged`; keep `calculate_risk()` signature stable |
| `analyzer/evaluate.py` | Pass ML anomaly score and intelligence enrichment through `extra_evidence` |
| `analyzer/timing/detector.py` | Expose extracted timing features (mean, stddev, percentiles) alongside alarm, so the ML layer can consume them |
| `analyzer/service/core.py` | Add event broadcast hooks so the WebSocket layer can subscribe to `on_device_event`, `_decide`, and `_input_anomaly` outcomes |
| `analyzer/monitor.py` | Add `on_assessment` callback integration for the dashboard event stream |
| `requirements.txt` | Add backend (FastAPI, uvicorn, pydantic, python-jose, bcrypt, websockets) and ML (scikit-learn, numpy, joblib) dependencies |

---

## 6. New Modules Required

### 6.1 Web Dashboard Backend

| Module | Purpose |
|--------|---------|
| `dashboard/__init__.py` | Dashboard package |
| `dashboard/app.py` | FastAPI application factory |
| `dashboard/config.py` | Dashboard configuration (environment variables, secrets) |
| `dashboard/database.py` | SQLite database connection and schema |
| `dashboard/models.py` | Pydantic models for API request/response |
| `dashboard/auth.py` | JWT authentication, password hashing, RBAC |
| `dashboard/routes/overview.py` | Overview statistics API |
| `dashboard/routes/devices.py` | Device monitoring API |
| `dashboard/routes/threats.py` | Threat detection feed API |
| `dashboard/routes/trust.py` | Trust management API (proxied through service IPC) |
| `dashboard/routes/audit.py` | Audit log query API |
| `dashboard/routes/analytics.py` | Analytics and reports API |
| `dashboard/websocket.py` | WebSocket event broadcasting |
| `dashboard/bridge.py` | Bridge between service IPC events and dashboard |

### 6.2 Web Dashboard Frontend

| Path | Purpose |
|------|---------|
| `frontend/` | Next.js application |
| `frontend/src/app/` | App router pages (overview, devices, threats, trust, audit, analytics) |
| `frontend/src/components/` | Reusable UI components |
| `frontend/src/lib/` | API client, WebSocket hooks, utilities |

### 6.3 ML Behavioural Anomaly Detection

| Module | Purpose |
|--------|---------|
| `analyzer/ml/__init__.py` | ML package |
| `analyzer/ml/features.py` | Timing feature extraction (mean, stddev, percentiles, burst frequency) |
| `analyzer/ml/profiles.py` | Device-specific behavioural baselines |
| `analyzer/ml/model.py` | Isolation Forest anomaly detector with training/inference |
| `analyzer/ml/training.py` | Training pipeline with synthetic data generation |
| `analyzer/ml/integration.py` | Bridges ML scores into the risk engine |

### 6.4 Cloud Threat Intelligence

| Module | Purpose |
|--------|---------|
| `analyzer/intelligence/__init__.py` | Intelligence package |
| `analyzer/intelligence/provider.py` | Abstract provider interface |
| `analyzer/intelligence/reputation.py` | Device reputation lookups |
| `analyzer/intelligence/cache.py` | Local intelligence cache with TTL |
| `analyzer/intelligence/normalizer.py` | Normalize results across providers |

---

## 7. Integration Dependencies

```
                    ┌──────────────────┐
                    │  Next.js Frontend │
                    └────────┬─────────┘
                             │ HTTP / WebSocket
                    ┌────────┴─────────┐
                    │  FastAPI Backend  │
                    │  (dashboard/)     │
                    └────────┬─────────┘
                             │
              ┌──────────────┼──────────────┐
              │              │              │
     ┌────────┴───┐  ┌──────┴─────┐  ┌────┴──────┐
     │ SQLite DB  │  │  Service   │  │ ML Engine │
     │ (events,   │  │  Bridge    │  │ (anomaly  │
     │  sessions) │  │  (IPC)     │  │  scoring) │
     └────────────┘  └──────┬─────┘  └────┬──────┘
                            │              │
                    ┌───────┴──────────────┴───────┐
                    │  Existing SYMPACT Service     │
                    │  (risk engine, audit log,     │
                    │   enforcement, trust mgr)     │
                    └──────────────┬────────────────┘
                                   │
                    ┌──────────────┴────────────────┐
                    │  Intelligence Cache            │
                    │  (optional cloud enrichment)   │
                    └───────────────────────────────┘
```

**Key integration points:**

1. **Dashboard -> Service**: The FastAPI backend communicates with the existing service through its IPC mechanism (Unix socket / named pipe). It never bypasses the service to modify trust or enforcement.
2. **ML -> Risk Engine**: ML anomaly scores are injected as `extra_evidence` in `evaluate_device()`, contributing to the existing risk calculation.
3. **Intelligence -> Risk Engine**: Cloud intelligence results are injected as supplementary evidence, not authoritative decisions.
4. **Dashboard -> Audit Log**: The audit log is read directly for display (append_event is called by the service, not by the dashboard). The dashboard stores its own session/analytics data in SQLite.
5. **WebSocket -> Monitor**: The service bridge subscribes to device events and broadcasts them over WebSocket to connected dashboard clients.

---

## 8. Security Boundaries Preserved

- The dashboard runs as an unprivileged process; all enforcement goes through the service IPC.
- Authentication for the web dashboard is independent of the OS-level IPC authentication.
- The dashboard never writes to the trust registry, audit log or enforcement policy directly.
- ML model training data contains only timing metadata, never keystroke content.
- Cloud intelligence lookups use only VID/PID (public identifiers), never serial numbers or user data.
