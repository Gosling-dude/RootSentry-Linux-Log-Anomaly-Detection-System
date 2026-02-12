from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Deque, Dict, List, Set, Tuple

from rootsentry.config import RuleConfig
from rootsentry.models import Alert, LogEvent


class RuleEngine:
    def __init__(self, config: RuleConfig):
        self.config = config
        self.failed_by_ip: Dict[str, Deque[datetime]] = defaultdict(deque)
        self.failed_users_by_ip: Dict[str, Dict[str, datetime]] = defaultdict(dict)
        self.seen_login_ip_by_user: Dict[str, Set[str]] = defaultdict(set)
        self.service_restarts: Dict[str, Deque[datetime]] = defaultdict(deque)

    def evaluate(self, event: LogEvent) -> List[Alert]:
        alerts: List[Alert] = []
        now = event.timestamp

        if event.event_type == "failed_ssh_login" and event.source_ip:
            alerts.extend(self._check_brute_force(event, now))
            alerts.extend(self._check_multi_user_fail(event, now))

        if event.event_type == "successful_ssh_login" and event.username and event.source_ip:
            alert = self._check_new_ip_login(event)
            if alert:
                alerts.append(alert)

        if event.event_type in {"sudo_command", "privilege_escalation"}:
            alert = self._check_sudo_off_hours(event)
            if alert:
                alerts.append(alert)

        if event.event_type == "service_restart":
            alert = self._check_service_restart(event, now)
            if alert:
                alerts.append(alert)

        return alerts

    def _check_brute_force(self, event: LogEvent, now: datetime) -> List[Alert]:
        timeline = self.failed_by_ip[event.source_ip]
        timeline.append(now)
        self._trim_old(timeline, now, self.config.brute_force_window_seconds)
        if len(timeline) < self.config.brute_force_attempts:
            return []
        return [
            Alert(
                timestamp=now,
                severity="High",
                event_type="brute_force_detected",
                description=(
                    f"{len(timeline)} failed SSH attempts from {event.source_ip} "
                    f"within {self.config.brute_force_window_seconds}s"
                ),
                affected_ip=event.source_ip,
            )
        ]

    def _check_new_ip_login(self, event: LogEvent) -> Alert | None:
        known_ips = self.seen_login_ip_by_user[event.username]
        if self.config.suspicious_login_new_ip and known_ips and event.source_ip not in known_ips:
            alert = Alert(
                timestamp=event.timestamp,
                severity="Medium",
                event_type="new_ip_login",
                description=f"User {event.username} logged in from unseen IP {event.source_ip}",
                affected_user=event.username,
                affected_ip=event.source_ip,
            )
        else:
            alert = None
        known_ips.add(event.source_ip)
        return alert

    def _check_sudo_off_hours(self, event: LogEvent) -> Alert | None:
        hour = event.timestamp.hour
        start = self.config.sudo_off_hours_start
        end = self.config.sudo_off_hours_end
        is_off_hours = hour >= start or hour < end
        if not is_off_hours:
            return None
        return Alert(
            timestamp=event.timestamp,
            severity="Medium",
            event_type="sudo_off_hours",
            description="Privilege operation occurred outside normal hours",
            affected_user=event.username,
            affected_ip=event.source_ip,
        )

    def _check_multi_user_fail(self, event: LogEvent, now: datetime) -> List[Alert]:
        users = self.failed_users_by_ip[event.source_ip]
        user = event.username or "unknown"
        users[user] = now
        threshold = self.config.multi_user_fail_ip_threshold
        valid_users = [
            username
            for username, ts in users.items()
            if (now - ts).total_seconds() <= self.config.brute_force_window_seconds
        ]
        if len(valid_users) < threshold:
            return []
        return [
            Alert(
                timestamp=event.timestamp,
                severity="High",
                event_type="multi_user_auth_fail",
                description=f"Multiple users failed auth from IP {event.source_ip}: {', '.join(valid_users)}",
                affected_ip=event.source_ip,
                details={"users": valid_users},
            )
        ]

    def _check_service_restart(self, event: LogEvent, now: datetime) -> Alert | None:
        service = event.process_name or "unknown"
        timeline = self.service_restarts[service]
        timeline.append(now)
        self._trim_old(timeline, now, self.config.service_restart_window_seconds)
        if len(timeline) < self.config.service_restart_threshold:
            return None
        return Alert(
            timestamp=event.timestamp,
            severity="Medium",
            event_type="unexpected_service_restart",
            description=(
                f"Service {service} restarted {len(timeline)} times in "
                f"{self.config.service_restart_window_seconds}s"
            ),
            details={"service": service, "count": len(timeline)},
        )

    @staticmethod
    def _trim_old(values: Deque[datetime], now: datetime, window_seconds: int) -> None:
        cutoff = now - timedelta(seconds=window_seconds)
        while values and values[0] < cutoff:
            values.popleft()
