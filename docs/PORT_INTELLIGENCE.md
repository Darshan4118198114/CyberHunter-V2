# CYBERHUNTER — Port Intelligence Engine

The **CyberHunter Port Intelligence Engine** is a first-class host-level attack surface intelligence sensor that monitors exposed network endpoints, identifies owning processes and users, classifies reachability tiers, maintains security baselines, and computes transparent, explainable 0–100 risk scores.

---

## 1. Architecture Overview

```text
CyberHunter Agent (Local Sensor / CLI / Background Worker)
  │
  ▼
Port Discovery Engine (Linux /proc & ss, Windows netstat, macOS lsof, psutil)
  │
  ▼
Process & Service Mapper (Socket Inode -> PID -> Executable -> User -> Heuristic Service)
  │
  ▼
Exposure Classifier (Locally Accessible vs Network Accessible vs Internet Exposed)
  │
  ▼
Baseline Comparator (Approved vs Expected vs Unexpected vs Baseline Violation)
  │
  ▼
Transparent Risk Scorer (Explainable Additive 0-100 Score Breakdown)
  │
  ▼
Alert Deduplicator & Transition Stream (PORT_OPENED, PORT_CLOSED, BINDING_CHANGED, etc.)
  │
  ▼
CyberHunter Correlation Engine (Evidence + Observations + Threat Graph + Cases)
  │
  ▼
REST APIs & Web Console (Port Table, Detail Drawer, Baseline Rules, Alerts)
```

---

## 2. Core Detection & Classification Capabilities

### 2.1 Multi-Tier Reachability

CyberHunter distinguishes between distinct exposure tiers rather than assuming every open port is Internet-facing:

| Exposure Tier | Address Binding | Description |
|---|---|---|
| `LOCALLY_ACCESSIBLE` | `127.0.0.1`, `::1` | Bound strictly to loopback interface. Inaccessible across network. |
| `NETWORK_ACCESSIBLE` | `0.0.0.0`, `::`, `192.168.x.x`, `10.x.x.x` | Bound to network interfaces. Accessible across local LAN or subnets. |
| `INTERNET_EXPOSED` | Public IP without firewall | Confirmed direct external routing. |
| `UNKNOWN` | Dynamic/Unverified | Reachability cannot be deterministically verified without firewall context. |

### 2.2 Heuristic Service & Process Mapping

The engine never relies solely on port numbers. It inspects process binary names, parent processes, and execution metadata:

- **Confirmed:** Process binary matches verified signatures (`mysqld` -> MySQL, `postgres` -> PostgreSQL, `sshd` -> OpenSSH, `nginx` -> Nginx).
- **Probable:** Generic script engines (`python`, `node`, `java`) or well-known fallback ports with unverified processes.
- **Unknown:** Custom or unclassified listeners.

### 2.3 State Change & Baseline Events

When host networking state transitions occur, structured events are emitted:

- `PORT_OPENED`: New listening endpoint detected.
- `PORT_CLOSED`: Previously active listener closed.
- `SERVICE_CHANGED`: Service running on a port was replaced.
- `PROCESS_CHANGED`: Binary or PID owning a port changed.
- `BINDING_CHANGED`: Binding shifted (e.g. `127.0.0.1` -> `0.0.0.0`).
- `EXPOSURE_CHANGED`: Reachability tier escalated.
- `BASELINE_VIOLATION`: Port opened outside approved security baseline.

---

## 3. Transparent Explainable Risk Scoring (0–100)

Every risk score is deterministic and accompanied by an itemized breakdown:

| Factor | Points | Rationale |
|---|---|---|
| Baseline Violation | +30 | Explicit policy prohibition. |
| Unexpected Port | +20 | Port not present in host or role baseline. |
| Broad Network Binding | +20 | Bound to `0.0.0.0` or `::` instead of loopback. |
| Sensitive Service | +20 | Database (MySQL, Postgres, Mongo), RDP, SMB, Telnet, SNMP. |
| Suspicious Process | +35 | Process name matches known attack tooling (`nc`, `mimikatz`, `meterpreter`, etc.). |
| Unknown Process | +15 | Socket ownership could not be verified due to missing process context. |
| Plaintext Protocol | +10 | Unencrypted HTTP, Telnet, POP3, IMAP, or LDAP. |
| New Port | +15 | Endpoint appeared during recent polling cycle. |

### Risk Tiers
- **0–24: LOW** — Approved baseline local services.
- **25–49: MEDIUM** — Standard expected network-accessible services.
- **50–74: HIGH** — Unexpected services, broad bindings, or sensitive listeners.
- **75–100: CRITICAL** — Unauthorized database exposure, unknown processes, or baseline violations.

---

## 4. Alert Deduplication

To prevent alert storms across continuous 30-second polling cycles:
- Steady-state listening ports update `last_seen_at` without re-triggering alerts.
- Alerts are keyed by `(host_id, protocol, port, alert_type)` with a configurable cooldown window (`CH_PORT_MONITOR_ALERT_COOLDOWN_SECONDS`, default: 3600s).
- Transition events only fire when a material attribute change occurs.

---

## 5. API Reference

All endpoints are versioned under `/api/v1/ports`:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/ports/overview` | Aggregated KPI metrics across all monitored hosts. |
| `GET` | `/api/v1/ports/hosts` | List registered host systems. |
| `GET` | `/api/v1/ports` | Query active port observations with filtering (`host_id`, `protocol`, `exposure`, `risk_level`, `baseline_status`). |
| `GET` | `/api/v1/ports/{port_id}` | Detailed socket inspection, process metadata, and risk breakdown. |
| `POST` | `/api/v1/ports/scan` | Execute on-demand local host discovery scan or submit external agent telemetry. |
| `GET` | `/api/v1/ports/baselines/all` | List security baseline expectation rules. |
| `POST` | `/api/v1/ports/baselines/create` | Create a new approved/denied baseline rule. |
| `DELETE` | `/api/v1/ports/baselines/{baseline_id}` | Remove a baseline rule. |
| `GET` | `/api/v1/ports/events/all` | Chronological audit stream of port state changes. |
| `GET` | `/api/v1/ports/alerts/all` | List actionable exposure alerts. |
| `PATCH` | `/api/v1/ports/alerts/{alert_id}/acknowledge` | Acknowledge an exposure alert. |

---

## 6. Configuration Options

Set via `.env` or system environment variables:

```ini
# Enable Port Intelligence
CH_PORT_MONITOR_ENABLED=true

# Polling Interval (seconds)
CH_PORT_MONITOR_INTERVAL_SECONDS=30

# Protocol Discovery
CH_PORT_MONITOR_TCP=true
CH_PORT_MONITOR_UDP=true
CH_PORT_MONITOR_IPV4=true
CH_PORT_MONITOR_IPV6=true

# Intelligence Engines
CH_PORT_MONITOR_PROCESS_MAPPING=true
CH_PORT_MONITOR_SERVICE_IDENTIFICATION=true
CH_PORT_MONITOR_BASELINE_DETECTION=true
CH_PORT_MONITOR_RISK_SCORING=true
CH_PORT_MONITOR_ALERTING=true

# Alert Cooldown (seconds)
CH_PORT_MONITOR_ALERT_COOLDOWN_SECONDS=3600

# Auto-seed baseline on first host scan
CH_PORT_MONITOR_AUTO_BASELINE_INITIAL_SCAN=true
```

---

## 7. Security and Safe Operation Guarantees

1. **Least Privilege & Safe Boundaries:** Inspection relies on native OS APIs, `/proc`, or safe non-shell subprocess parameters with strict timeouts. Unreadable sockets gracefully fall back to `UNKNOWN` without crashing.
2. **No Command Injection:** Process names and socket bindings are never passed to shell interpreters.
3. **No Aggressive Probing:** Telemetry is strictly passive and host-local; external network scanning is never performed.
4. **RBAC Protection:** Mutating baseline and scan endpoints require `admin`, `analyst`, or `threat_hunter` roles.

---

## 8. Deployment & Running

### Embedded Local Agent
Run continuous host monitoring directly from Python:
```bash
python -m cyberhunter.agent.runner --interval 30
```

### On-Demand Single Scan
```bash
python -m cyberhunter.agent.runner --once
```

### Full Demonstration Workflow
Execute the end-to-end 11-step verification script:
```bash
python scripts/demo-port-intelligence.py
```
