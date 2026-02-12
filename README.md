# RootSentry: Linux Log Anomaly Detection System

RootSentry simulates a lightweight SOC monitoring pipeline for Linux security monitoring and intrusion detection. It tails system logs, parses events into structured JSON, applies rule-based and statistical anomaly detection, and emits alerts to JSON + SQLite.

## Features

- Real-time log monitoring for:
  - `/var/log/auth.log`
  - `/var/log/syslog`
  - `/var/log/kern.log`
- Rotation-safe tailing with bounded queue
- Structured parser (timestamp, source IP, username, process, event type)
- Configurable rule engine:
  - Brute force (failed SSH burst)
  - New-IP login detection
  - Off-hours sudo/privilege usage
  - Multi-user auth failures from one IP
  - Unexpected service restarts
- Statistical anomaly detector:
  - Sliding-window login spikes vs baseline
  - Rare user behavior
  - IP frequency tracking
- Alert persistence:
  - `output/alerts.jsonl`
  - `output/alerts.db` (SQLite)
- Metrics and periodic summary:
  - Total logs processed
  - Alerts generated
  - Failed logins per minute
  - Top suspicious IPs
  - CPU and memory usage
- Optional REST API for alert querying (`FastAPI`)
- Replay mode for deterministic testing/demo

## Architecture

```mermaid
flowchart LR
  A[LogWatcher] --> B[Raw Queue]
  B --> C[LogParser]
  C --> D[RuleEngine]
  C --> E[AnomalyDetector]
  D --> F[AlertManager]
  E --> F
  C --> G[MetricsCollector]
  D --> G
  E --> G
  F --> H[alerts.jsonl]
  F --> I[SQLite alerts.db]
```

## Project Structure

```text
RootSentry/
  config/
    settings.yaml
  sample_logs/
    auth.log
    syslog.log
    kern.log
  scripts/
    demo.ps1
  src/rootsentry/
    alert_manager.py
    anomaly_detector.py
    api.py
    cli.py
    config.py
    log_parser.py
    log_watcher.py
    metrics.py
    models.py
    rule_engine.py
    soc_engine.py
  tests/
    test_parser.py
    test_rules.py
  benchmarks/
    performance.md
  main.py
  requirements.txt
```

## Setup

### Linux runtime

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -r requirements.txt
```

### Run replay demo

```bash
python main.py --mode replay --replay-dir sample_logs
```

### Run live monitoring

```bash
sudo python main.py --mode live --config config/settings.yaml
```

### Run with REST API

```bash
python main.py --mode replay --replay-dir sample_logs --serve-api
```

Then query:

```bash
curl http://127.0.0.1:8000/alerts
```

## Configurable Rules

Update `config/settings.yaml`:

- `rules.brute_force_attempts`
- `rules.brute_force_window_seconds`
- `rules.sudo_off_hours_start` / `rules.sudo_off_hours_end`
- `rules.multi_user_fail_ip_threshold`
- `rules.service_restart_threshold`
- `statistical.spike_multiplier`
- `statistical.sliding_window_seconds`

## Sample Alert Output

```json
{
  "timestamp": "2026-02-12T09:00:35",
  "severity": "High",
  "event_type": "brute_force_detected",
  "description": "5 failed SSH attempts from 203.0.113.10 within 60s",
  "affected_user": null,
  "affected_ip": "203.0.113.10",
  "details": {}
}
```

## Testing

```bash
pytest -q
```

## Security Engineering Concepts Demonstrated

- Linux log analysis pipeline design
- Rule and behavior-based threat detection
- Real-time event processing with thread-safe queues
- Alert triage persistence for incident workflows
- Observability through metrics and periodic reporting
