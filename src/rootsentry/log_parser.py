from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from rootsentry.models import LogEvent


SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w\-\/.]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
USER_RE = re.compile(r"for\s+(?:invalid\s+user\s+)?(?P<username>[a-zA-Z0-9_\-\.]+)")
SUDO_USER_RE = re.compile(r"USER=(?P<username>[a-zA-Z0-9_\-\.]+)")


class LogParser:
    def parse(self, source_file: str, line: str) -> LogEvent:
        match = SYSLOG_RE.match(line)
        now = datetime.utcnow()

        if not match:
            return LogEvent(
                timestamp=now,
                raw=line,
                source_file=source_file,
                event_type="malformed",
                metadata={"reason": "regex_no_match"},
            )

        month = match.group("month")
        day = match.group("day")
        time_part = match.group("time")
        process = (match.group("process") or "unknown").split("/")[-1]
        message = match.group("message")

        timestamp = self._safe_timestamp(month, day, time_part, now)
        source_ip = self._extract_ip(message)
        username = self._extract_username(message)
        event_type = self._derive_event_type(process, message)

        return LogEvent(
            timestamp=timestamp,
            raw=line,
            source_file=source_file,
            source_ip=source_ip,
            username=username,
            process_name=process,
            event_type=event_type,
            metadata={"message": message},
        )

    @staticmethod
    def _safe_timestamp(month: str, day: str, clock: str, fallback: datetime) -> datetime:
        stamp = f"{fallback.year} {month} {day} {clock}"
        try:
            return datetime.strptime(stamp, "%Y %b %d %H:%M:%S")
        except ValueError:
            return fallback

    @staticmethod
    def _extract_ip(message: str) -> Optional[str]:
        match = IP_RE.search(message)
        return match.group(0) if match else None

    @staticmethod
    def _extract_username(message: str) -> Optional[str]:
        sudo = SUDO_USER_RE.search(message)
        if sudo:
            return sudo.group("username")
        generic = USER_RE.search(message)
        return generic.group("username") if generic else None

    @staticmethod
    def _derive_event_type(process: str, message: str) -> str:
        text = message.lower()
        process_lc = process.lower()
        if "failed password" in text and "sshd" in process_lc:
            return "failed_ssh_login"
        if "accepted password" in text and "sshd" in process_lc:
            return "successful_ssh_login"
        if "sudo" in process_lc or "sudo:" in text:
            return "sudo_command"
        if "session opened for user root" in text:
            return "privilege_escalation"
        if "starting" in text and "service" in text:
            return "service_start"
        if "stopped" in text and "service" in text:
            return "service_stop"
        if "restarted" in text or "restart" in text:
            return "service_restart"
        if "authentication failure" in text:
            return "authentication_failure"
        return "generic"
