"""Tests for the async SQLite Database wrapper."""
from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core.event import EventType, SecurityEvent, Severity


@pytest.fixture
def tmp_db_path(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "sentinel_test.db"
    monkeypatch.setattr("src.storage.database.DB_PATH", db_file)
    return db_file


def test_save_and_retrieve_event(tmp_db_path):
    from src.storage.database import Database

    async def run():
        db = Database()
        await db.connect()
        try:
            await db.save_event(SecurityEvent(
                event_type  = EventType.NEW_PERSISTENCE,
                description = "test persistence",
                severity    = Severity.CRITICAL,
                source      = "test",
                data        = {"plist_path": "/x.plist"},
            ))
            await db.save_event(SecurityEvent(
                event_type  = EventType.HIGH_CPU,
                description = "noisy",
                severity    = Severity.LOW,
                source      = "test",
            ))

            # min_severity should filter out LOW
            high_events = await db.get_events(min_severity=int(Severity.HIGH))
            assert len(high_events) == 1
            assert high_events[0]["event_type"] == EventType.NEW_PERSISTENCE
            assert high_events[0]["data"]["plist_path"] == "/x.plist"

            # event_type filter
            cpu_events = await db.get_events(event_type=EventType.HIGH_CPU)
            assert len(cpu_events) == 1

            counts = await db.get_event_counts()
            assert counts["critical"] == 1
            assert counts["low"]      == 1
            assert counts["total"]    == 2
        finally:
            await db.close()

    asyncio.run(run())


def test_save_metrics_history(tmp_db_path):
    from src.storage.database import Database

    async def run():
        db = Database()
        await db.connect()
        try:
            import time as _t
            now = _t.time()
            await db.save_metrics({
                "timestamp": now, "cpu_pct": 12.3, "mem_pct": 45.6,
                "disk_pct": 70.0, "net_sent_mb": 0.1, "net_recv_mb": 0.2,
                "connections": 10, "processes": 200, "anomaly_score": 0.1,
            })
            rows = await db.get_metrics_history(minutes=60)
            assert len(rows) == 1
            assert rows[0]["cpu_pct"] == pytest.approx(12.3)
            assert rows[0]["anomaly"] == pytest.approx(0.1)
        finally:
            await db.close()

    asyncio.run(run())
