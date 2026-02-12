from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional


@dataclass(slots=True)
class LogEvent:
    timestamp: datetime
    raw: str
    source_file: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    process_name: Optional[str] = None
    event_type: str = "unknown"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "raw": self.raw,
            "source_file": self.source_file,
            "source_ip": self.source_ip,
            "username": self.username,
            "process_name": self.process_name,
            "event_type": self.event_type,
            "metadata": self.metadata,
        }


@dataclass(slots=True)
class Alert:
    timestamp: datetime
    severity: str
    event_type: str
    description: str
    affected_user: Optional[str] = None
    affected_ip: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "severity": self.severity,
            "event_type": self.event_type,
            "description": self.description,
            "affected_user": self.affected_user,
            "affected_ip": self.affected_ip,
            "details": self.details,
        }
