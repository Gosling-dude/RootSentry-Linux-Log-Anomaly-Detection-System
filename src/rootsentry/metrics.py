from __future__ import annotations

import threading
from collections import Counter, deque
from datetime import datetime, timedelta
from typing import Deque, Dict, List, Tuple

import psutil

from rootsentry.models import Alert, LogEvent


class MetricsCollector:
    def __init__(self):
        self._lock = threading.Lock()
        self.total_logs_processed = 0
        self.alerts_generated = 0
        self.failed_login_timestamps: Deque[datetime] = deque()
        self.suspicious_ip_counts: Counter[str] = Counter()

    def record_event(self, event: LogEvent) -> None:
        with self._lock:
            self.total_logs_processed += 1
            if event.event_type in {"failed_ssh_login", "authentication_failure"}:
                self.failed_login_timestamps.append(event.timestamp)
            if event.source_ip:
                self.suspicious_ip_counts[event.source_ip] += 1

    def record_alerts(self, alerts: List[Alert]) -> None:
        if not alerts:
            return
        with self._lock:
            self.alerts_generated += len(alerts)

    def snapshot(self) -> Dict:
        with self._lock:
            now = datetime.utcnow()
            minute_ago = now - timedelta(minutes=1)
            while self.failed_login_timestamps and self.failed_login_timestamps[0] < minute_ago:
                self.failed_login_timestamps.popleft()

            cpu = psutil.cpu_percent(interval=None)
            memory = psutil.virtual_memory().percent

            return {
                "total_logs_processed": self.total_logs_processed,
                "alerts_generated": self.alerts_generated,
                "failed_logins_per_minute": len(self.failed_login_timestamps),
                "top_suspicious_ips": self.suspicious_ip_counts.most_common(5),
                "cpu_percent": cpu,
                "memory_percent": memory,
                "generated_at": now.isoformat(),
            }
