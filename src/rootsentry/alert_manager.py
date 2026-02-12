from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Iterable, List

from rootsentry.models import Alert


class AlertManager:
    def __init__(self, json_output_path: str, sqlite_path: str):
        self.json_output_path = Path(json_output_path)
        self.sqlite_path = Path(sqlite_path)
        self._lock = threading.Lock()
        self._ensure_storage()

    def _ensure_storage(self) -> None:
        self.json_output_path.parent.mkdir(parents=True, exist_ok=True)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.sqlite_path) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    description TEXT NOT NULL,
                    affected_user TEXT,
                    affected_ip TEXT,
                    details_json TEXT NOT NULL
                )
                """
            )
            connection.commit()

    def write_alerts(self, alerts: Iterable[Alert]) -> int:
        batch = list(alerts)
        if not batch:
            return 0

        with self._lock:
            self._write_json(batch)
            self._write_sqlite(batch)
        return len(batch)

    def _write_json(self, alerts: List[Alert]) -> None:
        with self.json_output_path.open("a", encoding="utf-8") as handle:
            for alert in alerts:
                handle.write(json.dumps(alert.to_dict()) + "\n")

    def _write_sqlite(self, alerts: List[Alert]) -> None:
        with sqlite3.connect(self.sqlite_path) as connection:
            connection.executemany(
                """
                INSERT INTO alerts (
                    timestamp, severity, event_type, description,
                    affected_user, affected_ip, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        alert.timestamp.isoformat(),
                        alert.severity,
                        alert.event_type,
                        alert.description,
                        alert.affected_user,
                        alert.affected_ip,
                        json.dumps(alert.details),
                    )
                    for alert in alerts
                ],
            )
            connection.commit()
