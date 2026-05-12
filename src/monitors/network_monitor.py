"""
Network monitor — watches active TCP/UDP connections every 10 seconds.

Detects:
  - Connections to known-bad ports (C2, RAT, backdoor ports)
  - C2 beacon patterns: same remote host hit repeatedly at regular intervals
  - Privacy-sensitive processes making unexpected outbound connections
  - Connections on exfiltration ports from untrusted processes
"""
from __future__ import annotations

import asyncio
import logging
import socket
from collections import defaultdict
from typing import TYPE_CHECKING

import psutil

from src.core.event import EventType, SecurityEvent, Severity
from src.detection.threat_intel import (
    EXFIL_PORTS, SUSPICIOUS_PORTS, TRUSTED_PROCESSES, score_connection,
)

if TYPE_CHECKING:
    from src.api.ws_manager import WSManager
    from src.storage.database import Database

logger = logging.getLogger(__name__)
INTERVAL     = 10   # seconds
BEACON_LIMIT = 8    # same host seen this many times → C2 beacon alert


class NetworkMonitor:
    def __init__(self, db: "Database", ws: "WSManager"):
        self._db      = db
        self._ws      = ws
        # Track how many times we've seen each (process, remote_ip) pair
        self._seen:   dict[tuple, int] = defaultdict(int)
        self._alerted: set[tuple]       = set()

    async def run(self):
        logger.info("Network monitor: started")
        while True:
            await self._check()
            await asyncio.sleep(INTERVAL)

    async def _check(self):
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return

        for conn in connections:
            if not conn.raddr:
                continue
            rip   = conn.raddr.ip
            rport = conn.raddr.port
            lport = conn.laddr.port if conn.laddr else 0

            # Resolve process name
            proc_name = "unknown"
            try:
                if conn.pid:
                    proc_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            score, reasons = score_connection(lport, rport, rip, proc_name)

            if score >= 4:
                key = (proc_name, rip, rport)
                if key not in self._alerted:
                    self._alerted.add(key)
                    severity = (
                        Severity.CRITICAL if score >= 9 else
                        Severity.HIGH     if score >= 7 else
                        Severity.MEDIUM
                    )
                    etype = EventType.BAD_PORT if rport in SUSPICIOUS_PORTS else EventType.SUSPICIOUS_CONN
                    await self._emit(SecurityEvent(
                        event_type  = etype,
                        description = f"{proc_name} → {rip}:{rport} (score {score}/10)",
                        severity    = severity,
                        source      = "network_monitor",
                        data        = {"process": proc_name, "remote_ip": rip,
                                       "remote_port": rport, "score": score,
                                       "reasons": reasons},
                    ))

            # C2 beacon detection: same process→host pair hit repeatedly
            beacon_key = (proc_name, rip)
            if proc_name not in TRUSTED_PROCESSES:
                self._seen[beacon_key] += 1
                if self._seen[beacon_key] == BEACON_LIMIT:
                    hostname = self._rdns(rip)
                    await self._emit(SecurityEvent(
                        event_type  = EventType.C2_BEACON,
                        description = (f"C2 BEACON PATTERN: {proc_name} has connected to "
                                       f"{hostname} ({rip}) {BEACON_LIMIT}+ times"),
                        severity    = Severity.HIGH,
                        source      = "network_monitor",
                        data        = {"process": proc_name, "remote_ip": rip,
                                       "hostname": hostname, "hit_count": BEACON_LIMIT},
                    ))

    def _rdns(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ip

    async def _emit(self, event: SecurityEvent):
        await self._db.save_event(event)
        await self._ws.broadcast(event.to_dict())
