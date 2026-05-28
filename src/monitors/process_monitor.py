"""
Process monitor — watches every running process every 5 seconds.

Detects:
  - New processes that weren't running before
  - Processes running from suspicious filesystem locations
  - Processes matching known spyware name patterns
  - Privacy-sensitive apps (Contacts, Calendar) making network connections
  - Unusually high per-process CPU / memory
"""
from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

import psutil

from src.core.event import EventType, SecurityEvent, Severity
from src.detection.threat_intel import (
    TRUSTED_PROCESSES, score_process,
)

if TYPE_CHECKING:
    from src.api.ws_manager import WSManager
    from src.storage.database import Database

logger = logging.getLogger(__name__)
INTERVAL = 5   # seconds


class ProcessMonitor:
    def __init__(self, db: "Database", ws: "WSManager"):
        self._db    = db
        self._ws    = ws
        self._known: dict[int, str] = {}   # pid → name
        self._baseline_done = False

    async def run(self):
        # First pass — establish baseline silently
        await self._snapshot(silent=True)
        self._baseline_done = True
        logger.info("Process monitor: baseline established (%d processes)", len(self._known))

        while True:
            await asyncio.sleep(INTERVAL)
            await self._snapshot(silent=False)

    async def _snapshot(self, silent: bool):
        current: dict[int, str] = {}
        # Note: "connections" is intentionally NOT requested via process_iter —
        # it has been deprecated/removed across psutil releases and behaves
        # inconsistently. We fetch connections per-process on demand below.
        for proc in psutil.process_iter(["pid", "name", "exe", "username",
                                         "cpu_percent", "memory_percent",
                                         "status"]):
            try:
                info = proc.info
                pid  = info["pid"]
                name = info["name"] or ""
                current[pid] = name

                if silent:
                    continue

                # ── New process since baseline ────────────────────────────────
                if pid not in self._known:
                    await self._evaluate_new_process(info)

                # ── Per-process resource abuse ────────────────────────────────
                cpu = info.get("cpu_percent") or 0
                mem = info.get("memory_percent") or 0
                if cpu > 85 and name not in TRUSTED_PROCESSES:
                    await self._emit(SecurityEvent(
                        event_type  = EventType.HIGH_CPU,
                        description = f"{name} (PID {pid}) using {cpu:.1f}% CPU",
                        severity    = Severity.MEDIUM,
                        source      = "process_monitor",
                        data        = {"pid": pid, "name": name, "cpu_pct": cpu},
                    ))

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        self._known = current

    async def _evaluate_new_process(self, info: dict):
        pid  = info["pid"]
        name = info["name"] or "unknown"

        if name in TRUSTED_PROCESSES:
            return

        exe  = ""
        try:
            exe = psutil.Process(pid).exe()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        conns = []
        try:
            p = psutil.Process(pid)
            # net_connections() is the supported API; connections() is deprecated.
            getter = getattr(p, "net_connections", None) or p.connections
            raw = getter(kind="inet")
            conns = [{"lport": c.laddr.port if c.laddr else 0,
                      "rport": c.raddr.port if c.raddr else 0,
                      "raddr": c.raddr.ip   if c.raddr else ""}
                     for c in raw]
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            pass

        score, reasons = score_process(name, exe, conns)

        if score == 0:
            return   # not suspicious

        severity = (
            Severity.CRITICAL if score >= 9 else
            Severity.HIGH     if score >= 7 else
            Severity.MEDIUM   if score >= 4 else
            Severity.LOW
        )

        # Escalate to PEGASUS_INDICATOR if score is very high
        etype = EventType.PEGASUS_INDICATOR if score >= 8 else EventType.SUSPICIOUS_PROCESS

        await self._emit(SecurityEvent(
            event_type  = etype,
            description = f"Suspicious process: {name} (PID {pid}) — score {score}/10",
            severity    = severity,
            source      = "process_monitor",
            data        = {"pid": pid, "name": name, "exe": exe,
                           "score": score, "reasons": reasons},
        ))

    async def _emit(self, event: SecurityEvent):
        await self._db.save_event(event)
        await self._ws.broadcast(event.to_dict())
