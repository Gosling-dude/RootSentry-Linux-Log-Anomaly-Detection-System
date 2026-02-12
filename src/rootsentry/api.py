from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, Query


def create_app(sqlite_path: str) -> FastAPI:
    app = FastAPI(title="RootSentry Alerts API", version="1.0.0")
    db_path = Path(sqlite_path)

    @app.get("/health")
    def health() -> Dict[str, str]:
        return {"status": "ok"}

    @app.get("/alerts")
    def list_alerts(limit: int = Query(default=100, ge=1, le=1000)) -> List[Dict[str, Any]]:
        if not db_path.exists():
            return []
        with sqlite3.connect(db_path) as connection:
            rows = connection.execute(
                """
                SELECT timestamp, severity, event_type, description, affected_user, affected_ip, details_json
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "timestamp": row[0],
                "severity": row[1],
                "event_type": row[2],
                "description": row[3],
                "affected_user": row[4],
                "affected_ip": row[5],
                "details": json.loads(row[6]),
            }
            for row in rows
        ]

    return app
