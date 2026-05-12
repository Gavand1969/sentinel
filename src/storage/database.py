"""
Async SQLite storage for all Sentinel events and metrics.
Uses aiosqlite so database writes never block the monitoring event loop.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

import aiosqlite

from src.core.event import SecurityEvent

logger = logging.getLogger(__name__)

DB_PATH = Path.home() / ".sentinel" / "sentinel.db"


class Database:
    def __init__(self):
        self._db: aiosqlite.Connection | None = None

    async def connect(self):
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        self._db = await aiosqlite.connect(DB_PATH)
        self._db.row_factory = aiosqlite.Row
        await self._create_tables()
        logger.info("Database: connected at %s", DB_PATH)

    async def close(self):
        if self._db:
            await self._db.close()

    async def _create_tables(self):
        await self._db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id          TEXT    PRIMARY KEY,
                timestamp   TEXT    NOT NULL,
                event_type  TEXT    NOT NULL,
                description TEXT    NOT NULL,
                severity    INTEGER NOT NULL,
                source      TEXT    NOT NULL,
                data        TEXT    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity DESC);
            CREATE INDEX IF NOT EXISTS idx_events_type     ON events(event_type);

            CREATE TABLE IF NOT EXISTS metrics (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   REAL    NOT NULL,
                cpu_pct     REAL,
                mem_pct     REAL,
                disk_pct    REAL,
                net_sent_mb REAL,
                net_recv_mb REAL,
                connections INTEGER,
                processes   INTEGER,
                anomaly     REAL
            );
            CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(timestamp DESC);
        """)
        await self._db.commit()

    async def save_event(self, event: SecurityEvent):
        await self._db.execute(
            """INSERT OR REPLACE INTO events
               (id, timestamp, event_type, description, severity, source, data)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (event.id, event.timestamp.isoformat(), event.event_type,
             event.description, int(event.severity), event.source,
             json.dumps(event.data)),
        )
        await self._db.commit()

    async def save_metrics(self, m: dict):
        await self._db.execute(
            """INSERT INTO metrics
               (timestamp, cpu_pct, mem_pct, disk_pct, net_sent_mb, net_recv_mb,
                connections, processes, anomaly)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (m.get("timestamp"), m.get("cpu_pct"), m.get("mem_pct"),
             m.get("disk_pct"), m.get("net_sent_mb"), m.get("net_recv_mb"),
             m.get("connections"), m.get("processes"), m.get("anomaly_score")),
        )
        await self._db.commit()

    async def get_events(self, limit: int = 200, min_severity: int = 1,
                         event_type: str | None = None) -> list[dict]:
        q    = "SELECT * FROM events WHERE severity >= ?"
        args: list = [min_severity]
        if event_type:
            q += " AND event_type = ?"
            args.append(event_type)
        q += " ORDER BY timestamp DESC LIMIT ?"
        args.append(limit)
        async with self._db.execute(q, args) as cursor:
            rows = await cursor.fetchall()
        return [
            {**dict(r), "data": json.loads(r["data"])}
            for r in rows
        ]

    async def get_metrics_history(self, minutes: int = 30) -> list[dict]:
        cutoff = __import__("time").time() - minutes * 60
        async with self._db.execute(
            "SELECT * FROM metrics WHERE timestamp >= ? ORDER BY timestamp ASC LIMIT 500",
            (cutoff,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [dict(r) for r in rows]

    async def get_event_counts(self) -> dict:
        async with self._db.execute(
            "SELECT severity, COUNT(*) as cnt FROM events GROUP BY severity"
        ) as cursor:
            rows = await cursor.fetchall()
        counts = {1: 0, 2: 0, 3: 0, 4: 0}
        for r in rows:
            counts[r["severity"]] = r["cnt"]
        return {
            "low":      counts[1],
            "medium":   counts[2],
            "high":     counts[3],
            "critical": counts[4],
            "total":    sum(counts.values()),
        }
