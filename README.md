# Sentinel — Personal Endpoint Security Monitor

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/)
[![Platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey.svg)]()
[![Tests](https://img.shields.io/badge/tests-pytest-green.svg)]()

Sentinel is a **lightweight, locally-running behavioural endpoint monitor** for macOS. It watches your machine for the kinds of activity that commercial spyware (Pegasus, FinSpy, Predator, Candiru) and commodity malware tend to produce — new persistence items, suspicious processes, anomalous network connections, integrity changes to critical files, and statistical deviations from your machine's baseline — and streams every detection to a live web dashboard on `localhost`.

It is built as a **portfolio / educational project** to demonstrate detection-engineering concepts (behavioral signatures, scoring, baselining, anomaly detection) end-to-end in a small, readable codebase.

> ⚠️ **Honest scope statement.** Sentinel is **not** an EDR replacement and it is **not** going to catch a real nation-state implant on its own. It implements public, well-known heuristics. A targeted attacker with kernel-level access can defeat any of these checks. See the [Limitations](#limitations-and-honest-assessment) section before you draw conclusions from its output. For high-risk individuals, the right tools are Apple Lockdown Mode, Amnesty MVT for mobile devices, and a vetted commercial EDR.

---

## Table of Contents

- [What it monitors](#what-it-monitors)
- [Architecture](#architecture)
- [Install & run](#install--run)
- [Sample output](#sample-output)
- [Detection logic](#detection-logic)
- [Limitations and honest assessment](#limitations-and-honest-assessment)
- [Security and privacy model](#security-and-privacy-model)
- [iPhone detection (use MVT)](#iphone-detection-use-mvt)
- [Development](#development)
- [Roadmap](#roadmap)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## What it monitors

Sentinel runs five monitors concurrently inside one Python process. Each emits `SecurityEvent` records that are persisted to a local SQLite database and broadcast to any connected dashboard via WebSocket.

| Monitor | Cadence | Watches for |
|---|---|---|
| `ProcessMonitor` | 5 s | New processes; processes from suspicious paths (`/tmp`, `~/Library/Caches`, etc.); names matching known spyware/RAT patterns; privacy-sensitive apps making network calls; per-process CPU spikes. |
| `NetworkMonitor` | 10 s | Outbound connections to known-bad ports (e.g. 4444 Metasploit, IRC C2 ports); repeated beacon-like connections from the same process to the same host; untrusted processes on common exfil ports. |
| `PersistenceMonitor` | 30 s | New `LaunchDaemon` / `LaunchAgent` plists, with extra weight when the binary lives in a suspicious location, is hidden, or the plist mimics an Apple service. |
| `FileMonitor` | 60 s | SHA-256 changes to integrity-critical files: `/etc/hosts`, `/etc/sudoers`, `/etc/passwd`, `~/.ssh/authorized_keys`, shell profiles. |
| `MLDetector` (via `SystemMonitor`) | 10 s | After ~17 min of baseline (`100` samples), trains an `IsolationForest` on CPU/memory/disk/net/connection/process counts. Flags statistical outliers from your normal pattern. Retrains hourly. |

Severity is graded `LOW → MEDIUM → HIGH → CRITICAL`. The dashboard's threat-level badge reflects the highest-severity event seen.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                          main.py                              │
│  (FastAPI app + uvicorn + monitor task launcher)              │
└────────┬───────────────┬───────────────┬──────────────┬───────┘
         │               │               │              │
   ┌─────▼─────┐   ┌─────▼─────┐   ┌────▼─────┐   ┌────▼─────┐
   │ Monitors  │──▶│ Database  │   │WSManager │──▶│ Dashboard│
   │ (5×)      │   │(aiosqlite)│   │(WebSocket)│   │ (browser)│
   └─────┬─────┘   └───────────┘   └──────────┘   └──────────┘
         │
   ┌─────▼─────────────┐
   │ threat_intel.py   │  ← scoring functions (pure, unit-tested)
   │ ml_detector.py    │
   └───────────────────┘
```

- **Async-first**: every monitor is an `asyncio` coroutine; DB writes use `aiosqlite`; WebSocket broadcast is non-blocking.
- **No external network egress.** All processing is on-device. No telemetry, no cloud calls.
- **Scoring is centralised** in `src/detection/threat_intel.py` and pure, which is why it is the most testable surface — see `tests/test_threat_intel.py`.

Full source tree:

```
sentinel/
├── main.py                          # Entry point — FastAPI app + monitor launcher
├── requirements.txt
├── src/
│   ├── core/event.py                # SecurityEvent dataclass + severity levels
│   ├── monitors/
│   │   ├── process_monitor.py
│   │   ├── network_monitor.py
│   │   ├── system_monitor.py
│   │   ├── file_monitor.py
│   │   └── persistence_monitor.py
│   ├── detection/
│   │   ├── threat_intel.py          # IOCs, behavioral signatures, scoring
│   │   └── ml_detector.py           # IsolationForest anomaly detection
│   ├── storage/database.py          # Async SQLite
│   ├── api/
│   │   ├── routes.py                # REST API endpoints
│   │   └── ws_manager.py            # WebSocket fan-out
│   └── alerts/notifier.py           # Desktop notifications + rate limiting
├── static/                          # Dashboard frontend (no build step)
└── tests/                           # pytest unit + smoke tests
```

---

## Install & run

**Requirements.** Python 3.12, macOS (officially) — most of the code is portable, but persistence-monitor paths and the launch-daemon model are macOS-specific.

```bash
git clone https://github.com/Gavand1969/sentinel.git
cd sentinel
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

Open **http://127.0.0.1:8765** in your browser.

### Run with elevated privileges (recommended)

`psutil.net_connections()` and many `Process(...).exe()` / `username` lookups require root on macOS. Without root, the network monitor will run in a degraded mode (it will silently see only your own processes' connections) and many processes will appear as `unknown`.

```bash
sudo python main.py
```

If you do not want to run as root, the file/persistence/process/ML monitors still work; only network visibility is reduced.

### First-run behaviour

- Sentinel creates `~/.sentinel/` (DB, ML model). Nothing is written elsewhere.
- The first ~17 minutes are spent collecting an ML baseline. During that window the **ML Anomaly** card on the dashboard shows `Training…`.
- The process monitor establishes a one-pass "known process" baseline silently on startup, so existing long-running processes don't fire as "new".

---

## Sample output

A typical run on a clean macOS user account looks like this (logs trimmed):

```text
15:09:30  INFO  src.storage.database — Database: connected at /Users/you/.sentinel/sentinel.db
15:09:30  INFO  sentinel — Sentinel is running — dashboard at http://127.0.0.1:8765
15:09:30  INFO  sentinel — All monitors starting…
15:09:30  INFO  src.monitors.process_monitor — Process monitor: baseline established (243 processes)
15:09:30  INFO  src.monitors.network_monitor — Network monitor: started
15:09:30  INFO  src.monitors.system_monitor — System monitor: started
15:09:31  INFO  src.monitors.file_monitor — File integrity monitor: baseline set for 7 files
15:09:31  INFO  src.monitors.persistence_monitor — Persistence monitor: baselined 142 launch items
```

A representative event written to the SQLite DB:

```json
{
  "id":         "90012287-1ddb-44a3-9fb7-d950e84a3c42",
  "timestamp":  "2026-05-28T15:09:31.248822",
  "event_type": "c2_beacon_pattern",
  "description": "C2 BEACON PATTERN: unknown has connected to 10.12.175.192 8+ times",
  "severity":      3,
  "severity_label": "HIGH",
  "source":       "network_monitor",
  "data": {
    "process":    "unknown",
    "remote_ip":  "10.12.175.192",
    "hostname":   "10.12.175.192",
    "hit_count":  8
  }
}
```

You can also query the REST API directly while it's running:

```bash
curl http://127.0.0.1:8765/api/status
curl 'http://127.0.0.1:8765/api/events?limit=10&min_severity=3'
curl http://127.0.0.1:8765/api/metrics
```

---

## Detection logic

All scoring lives in `src/detection/threat_intel.py` and is unit-tested in `tests/test_threat_intel.py`. The scoring is intentionally simple and additive (capped at 10) so it's easy to audit and tune.

### Process scoring

| Signal | Weight |
|---|---|
| Running from `/tmp`, `/var/tmp`, `~/Library/Caches`, `~/Library/Containers`, `/var/folders`, `~/.local/share` | +3 |
| Running from a strong-signal path (e.g. `/private/var/mobile`, hidden dir under `Application Support`, `/private/tmp/.`) | +5 |
| Name matches a regex pattern for known spyware / RATs (`pegasus`, `finspy`, `keylogger`, `netcat`, …) | +4 |
| Privacy-sensitive process (Contacts, Calendar, Reminders) with **any** open connection | +5 |
| Open connection to a known-bad port (4444, 31337, 6667, …) | +4 |
| Open connection to a common exfil port (8443, 8080, 2053, …) | +2 |

Mapping: ≥4 → MEDIUM, ≥7 → HIGH, ≥8 → tagged `pegasus_behavioral_indicator`, ≥9 → CRITICAL.

### C2 beacon detection

The network monitor counts how many times each `(process_name, remote_ip)` pair has appeared across polls. When the count crosses `BEACON_LIMIT = 8` (≈80 seconds at the 10 s poll interval) **and** the process is not in the trusted-process allowlist, it fires a single `c2_beacon_pattern` event. This is the classic "low-and-slow callback" pattern used by most C2 frameworks.

### Persistence scoring

| Signal | Weight |
|---|---|
| Binary path in a suspicious location | +6 |
| Binary filename starts with `.` (hidden) | +4 |
| Plist label is `com.apple.*` but binary is not on an Apple path | +5 |

A new `.plist` appearing in any of `~/Library/LaunchAgents`, `/Library/LaunchDaemons`, `/Library/LaunchAgents`, `/Library/StartupItems` after baseline triggers an event. This is the **single most useful signal** in the whole tool — durable malware on macOS must persist somewhere on disk, and these directories are the only mainstream options.

---

## Limitations and honest assessment

This section exists because security tools that overclaim are worse than useless — they create false confidence.

**What Sentinel can plausibly catch**
- Commodity malware and RATs that don't bother hiding their persistence.
- Unsophisticated implants that drop binaries in obvious locations or use well-known C2 ports.
- Modifications to host integrity files (the easy `/etc/hosts` redirect trick).
- New `LaunchDaemons` / `LaunchAgents` that appear after first run.
- Gross statistical anomalies in system behaviour (after the 17-minute baseline).

**What Sentinel will not catch**
- **Pegasus and other nation-state implants.** Modern Pegasus is heavily memory-resident, uses signed/legitimate-looking persistence, and evades exactly this kind of heuristic. The "Pegasus" labelling on this tool refers to the *category* of behaviour it watches for, not a guarantee of detection. If you need real Pegasus-grade detection, use **Apple Lockdown Mode**, monitor `Console.app` shutdown logs, and run [**Amnesty MVT**](https://github.com/mvt-project/mvt) against your iPhone backups.
- Kernel-mode rootkits. `psutil` can only see what userland can see.
- Anything an attacker who already has root wants to hide.
- Encrypted-in-transit exfiltration to legitimate cloud providers (the bytes look normal, the destination looks normal).
- Living-off-the-land attacks using only signed Apple binaries.

**False positives — expect them**
- New plists during a software update, Xcode install, or homebrew service install will fire `NEW_PERSISTENCE` events. These are legitimate.
- Many app helpers run from `~/Library/Caches` and are flagged as "running from suspicious location" at MEDIUM severity. Tune the allowlist for your machine.
- The ML detector flags **statistical anomalies**, not threats — a heavy CI/build run looks anomalous and is not malicious.
- Running inside a corporate VPN/zero-trust environment will produce repeated C2-beacon false positives against the agent's home-call IPs. Add internal endpoints to the trusted set for your environment.

**Operational caveats**
- The dashboard is `localhost`-only and **unauthenticated**. Anyone with local user access can read it. Do not bind it to `0.0.0.0`.
- Without root, network visibility is partial and many process attributes will be `unknown` (see [Install & run](#install--run)).
- This is a single-process app. If Sentinel crashes, monitoring stops; restart it manually. There is no watchdog.
- ML scoring depends on a stable baseline. If you train it during an unusual day, expect noise for a while afterwards.

---

## Security and privacy model

- **Local-only by design.** Sentinel binds to `127.0.0.1:8765` and makes no outbound connections. The only external resources the dashboard loads are Google Fonts and `cdn.jsdelivr.net` (Chart.js) — both can be self-hosted by replacing the `<link>`/`<script>` tags in `static/index.html` if you want a fully air-gapped install.
- **No telemetry.** Nothing is sent to the author, to any analytics service, or to any cloud.
- **Data at rest** lives in `~/.sentinel/`:
  - `sentinel.db` — SQLite of events and metrics
  - `ml_model.joblib` / `ml_scaler.joblib` — trained anomaly model
- To uninstall completely: stop the process and `rm -rf ~/.sentinel/`.
- The dashboard escapes user-controlled fields (process names, paths) when rendering. The REST endpoints validate `limit`, `min_severity`, and `minutes` against bounded ranges.
- The WebSocket endpoint has **no origin/authentication check** because the server binds to localhost only. If you intend to expose this beyond localhost (you almost certainly should not), add auth first.

### Threat model

Sentinel assumes the attacker is **not** already running as root on your machine and has **not** compromised the Python interpreter or its dependencies. It is a *visibility* tool, not a *containment* tool — it cannot stop an in-progress compromise, only surface symptoms.

---

## iPhone detection (use MVT)

For your iPhone, use Amnesty International's [Mobile Verification Toolkit](https://github.com/mvt-project/mvt) — the canonical open-source forensic tool for spyware indicators on iOS:

```bash
pip install mvt
# Back up your iPhone via Finder (not iCloud), then:
mvt-ios check-backup ~/Library/Application\ Support/MobileSync/Backup/<device-id>
```

MVT checks against Amnesty's continuously-updated STIX database of confirmed Pegasus/Predator domains, IPs, and process signatures. It will produce a definitive verdict in a way that *no behavioural monitor on a separate host* can.

---

## Development

### Running the tests

```bash
pip install pytest
python -m pytest -q
```

The test suite covers:
- `tests/test_threat_intel.py` — scoring contract (catches accidental rule regressions)
- `tests/test_event.py` — `SecurityEvent` serialization
- `tests/test_database.py` — async DB round-trip
- `tests/test_ml_detector.py` — IsolationForest training/scoring on a deterministic baseline
- `tests/test_smoke_import.py` — every module imports and the FastAPI app builds

### Manual smoke check

```bash
python main.py
# in another shell:
curl -s http://127.0.0.1:8765/api/health        # {"status":"ok"}
curl -s http://127.0.0.1:8765/api/status | jq
```

### Tuning detection

- Add trusted process names to `TRUSTED_PROCESSES` in `src/detection/threat_intel.py` to suppress noisy benign processes.
- Adjust `BEACON_LIMIT` in `src/monitors/network_monitor.py` if you see too many beacon false positives.
- Adjust `MIN_TRAIN_SAMPLES` / `RETRAIN_INTERVAL` in `src/detection/ml_detector.py` to change baseline behaviour.

---

## Roadmap

- [ ] macOS `.app` bundle with one-click installer
- [ ] Email + Slack alert integration
- [ ] Live threat intel feed updates (Amnesty STIX database)
- [ ] iOS companion app (network traffic monitoring)
- [ ] Windows / Linux support
- [ ] Automated MVT iPhone scan integration
- [ ] Per-process anomaly model (in addition to host-level)
- [ ] Allowlist persistence / per-machine tuning UI

---

## Disclaimer

Sentinel is a **defensive** security tool. It runs only on the machine where it is installed; it does **not** perform offensive actions, scan other hosts, exploit any vulnerability, or probe systems you do not own. It is provided **as-is** with no warranty under the MIT license; the author makes no representation that it will detect any specific piece of malware. **Do not rely on Sentinel as your sole defence.** If you are at elevated risk (journalist, dissident, executive, lawyer), engage a professional security team.

---

## License

MIT — see [LICENSE](LICENSE)
