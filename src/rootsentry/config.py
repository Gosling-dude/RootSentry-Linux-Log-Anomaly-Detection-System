from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

import yaml


@dataclass(slots=True)
class RuleConfig:
    brute_force_attempts: int = 5
    brute_force_window_seconds: int = 60
    suspicious_login_new_ip: bool = True
    sudo_off_hours_start: int = 20
    sudo_off_hours_end: int = 6
    multi_user_fail_ip_threshold: int = 3
    service_restart_threshold: int = 3
    service_restart_window_seconds: int = 120


@dataclass(slots=True)
class StatisticalConfig:
    baseline_window_minutes: int = 60
    spike_multiplier: float = 2.5
    rare_user_min_events: int = 2
    sliding_window_seconds: int = 300


@dataclass(slots=True)
class RuntimeConfig:
    watch_files: List[str] = field(
        default_factory=lambda: [
            "/var/log/auth.log",
            "/var/log/syslog",
            "/var/log/kern.log",
        ]
    )
    poll_interval_seconds: float = 0.5
    summary_interval_seconds: int = 30
    json_alert_output: str = "output/alerts.jsonl"
    sqlite_path: str = "output/alerts.db"
    max_queue_size: int = 20000


@dataclass(slots=True)
class AppConfig:
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    rules: RuleConfig = field(default_factory=RuleConfig)
    statistical: StatisticalConfig = field(default_factory=StatisticalConfig)


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path)
    if not config_path.exists():
        return AppConfig()

    with config_path.open("r", encoding="utf-8") as handle:
        payload = yaml.safe_load(handle) or {}

    runtime_data: Dict = payload.get("runtime", {})
    rules_data: Dict = payload.get("rules", {})
    statistical_data: Dict = payload.get("statistical", {})

    runtime = RuntimeConfig(**{**RuntimeConfig().__dict__, **runtime_data})
    rules = RuleConfig(**{**RuleConfig().__dict__, **rules_data})
    statistical = StatisticalConfig(**{**StatisticalConfig().__dict__, **statistical_data})
    return AppConfig(runtime=runtime, rules=rules, statistical=statistical)
