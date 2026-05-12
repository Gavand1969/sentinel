"""
System monitor — collects CPU/memory/disk/network metrics every 10 seconds.
Feeds data to the ML detector and emits alerts on threshold violations.
Also provides the live metrics stream to the dashboard.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import TYPE_CHECKING

import psutil

from src.core.event import EventType, SecurityEvent, Severity
from src.detection.ml_detector import MLDetector

if TYPE_CHECKING:
    from src.api.ws_manager import WSManager
    from src.storage.database import Database

logger = logging.getLogger(__name__)
INTERVAL = 10   # seconds

# Cached latest snapshot for the REST API
_latest_metrics: dict = {}
_net_baseline: dict = {}


def get_latest_metrics() -> dict:
    return _latest_metrics.copy()


class SystemMonitor:
    def __init__(self, db: "Database", ws: "WSManager", ml: MLDetector):
        self._db  = db
        self._ws  = ws
        self._ml  = ml
        self._net_prev = psutil.net_io_counters()
        self._prev_time = time.time()

    async def run(self):
        logger.info("System monitor: started")
        while True:
            metrics = await self._collect()
            _latest_metrics.update(metrics)

            # Feed ML detector
            anomaly_score = self._ml.add_sample(metrics)
            metrics["anomaly_score"] = anomaly_score
            metrics["ml_trained"]    = self._ml.is_trained
            metrics["ml_samples"]    = self._ml.sample_count

            # Broadcast metrics to dashboard
            await self._ws.broadcast({"type": "metrics", "data": metrics})

            # Persist metrics snapshot
            await self._db.save_metrics(metrics)

            # Threshold alerts
            await self._check_thresholds(metrics)

            # ML anomaly alert
            if anomaly_score is not None and anomaly_score > 0.75:
                await self._emit(SecurityEvent(
                    event_type  = EventType.ANOMALY,
                    description = f"ML anomaly detected — score {anomaly_score:.2f}/1.0 (system behaviour is unusual)",
                    severity    = Severity.HIGH if anomaly_score > 0.9 else Severity.MEDIUM,
                    source      = "ml_detector",
                    data        = {"anomaly_score": anomaly_score, **metrics},
                ))

            await asyncio.sleep(INTERVAL)

    async def _collect(self) -> dict:
        cpu    = psutil.cpu_percent(interval=1)
        mem    = psutil.virtual_memory()
        disk   = psutil.disk_usage("/")
        net_now = psutil.net_io_counters()
        now    = time.time()
        dt     = max(now - self._prev_time, 1)

        sent_mb = (net_now.bytes_sent - self._net_prev.bytes_sent) / 1e6 / dt
        recv_mb = (net_now.bytes_recv - self._net_prev.bytes_recv) / 1e6 / dt
        self._net_prev = net_now
        self._prev_time = now

        conns     = len(psutil.net_connections(kind="inet"))
        processes = len(psutil.pids())

        return {
            "cpu_pct":     round(cpu, 1),
            "mem_pct":     round(mem.percent, 1),
            "mem_used_gb": round(mem.used / 1e9, 2),
            "mem_total_gb":round(mem.total / 1e9, 2),
            "disk_pct":    round(disk.percent, 1),
            "net_sent_mb": round(sent_mb, 3),
            "net_recv_mb": round(recv_mb, 3),
            "connections": conns,
            "processes":   processes,
            "timestamp":   now,
        }

    async def _check_thresholds(self, m: dict):
        if m["cpu_pct"] > 90:
            await self._emit(SecurityEvent(
                event_type  = EventType.HIGH_CPU,
                description = f"System CPU critical: {m['cpu_pct']}%",
                severity    = Severity.HIGH,
                source      = "system_monitor",
                data        = m,
            ))
        elif m["cpu_pct"] > 75:
            await self._emit(SecurityEvent(
                event_type  = EventType.HIGH_CPU,
                description = f"System CPU elevated: {m['cpu_pct']}%",
                severity    = Severity.MEDIUM,
                source      = "system_monitor",
                data        = m,
            ))

        if m["mem_pct"] > 90:
            await self._emit(SecurityEvent(
                event_type  = EventType.HIGH_MEMORY,
                description = f"Memory critical: {m['mem_pct']}% used",
                severity    = Severity.HIGH,
                source      = "system_monitor",
                data        = m,
            ))

    async def _emit(self, event: SecurityEvent):
        await self._db.save_event(event)
        await self._ws.broadcast(event.to_dict())
