from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from statistics import mean
from typing import Deque, Dict, List, Tuple

from rootsentry.config import StatisticalConfig
from rootsentry.models import Alert, LogEvent


class AnomalyDetector:
    def __init__(self, config: StatisticalConfig):
        self.config = config
        self.login_activity: Deque[Tuple[datetime, int]] = deque()
        self.user_event_counts: Dict[str, int] = defaultdict(int)
        self.ip_event_counts: Dict[str, int] = defaultdict(int)
        self.total_events = 0

    def evaluate(self, event: LogEvent) -> List[Alert]:
        alerts: List[Alert] = []
        self.total_events += 1

        if event.source_ip:
            self.ip_event_counts[event.source_ip] += 1
        if event.username:
            self.user_event_counts[event.username] += 1

        if event.event_type in {"successful_ssh_login", "failed_ssh_login"}:
            alerts.extend(self._check_login_spike(event.timestamp))

        if event.username:
            alert = self._check_rare_user(event)
            if alert:
                alerts.append(alert)

        return alerts

    def _check_login_spike(self, now: datetime) -> List[Alert]:
        self.login_activity.append((now, 1))
        window = timedelta(seconds=self.config.sliding_window_seconds)
        cutoff = now - window
        while self.login_activity and self.login_activity[0][0] < cutoff:
            self.login_activity.popleft()

        current_count = sum(v for _, v in self.login_activity)
        baseline = self._baseline_average(now)

        if baseline <= 0:
            return []

        if current_count > baseline * self.config.spike_multiplier:
            return [
                Alert(
                    timestamp=now,
                    severity="Medium",
                    event_type="login_frequency_spike",
                    description=(
                        f"Login event spike detected. Current window={current_count}, "
                        f"baseline={baseline:.2f}"
                    ),
                    details={"current": current_count, "baseline": baseline},
                )
            ]
        return []

    def _baseline_average(self, now: datetime) -> float:
        baseline_minutes = self.config.baseline_window_minutes
        if baseline_minutes <= 0:
            return 0.0

        minute_buckets: Dict[int, int] = defaultdict(int)
        cutoff = now - timedelta(minutes=baseline_minutes)
        for timestamp, value in self.login_activity:
            if timestamp >= cutoff:
                key = int(timestamp.timestamp() // 60)
                minute_buckets[key] += value

        if not minute_buckets:
            return 0.0
        return mean(minute_buckets.values())

    def _check_rare_user(self, event: LogEvent) -> Alert | None:
        if self.user_event_counts[event.username] <= self.config.rare_user_min_events:
            return Alert(
                timestamp=event.timestamp,
                severity="Low",
                event_type="rare_user_activity",
                description=f"Rare user behavior observed for {event.username}",
                affected_user=event.username,
                affected_ip=event.source_ip,
                details={"count": self.user_event_counts[event.username]},
            )
        return None

    def top_suspicious_ips(self, limit: int = 5) -> List[Tuple[str, int]]:
        return sorted(self.ip_event_counts.items(), key=lambda item: item[1], reverse=True)[:limit]
