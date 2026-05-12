"""
Persistence monitor — scans macOS launch daemons and agents for new entries.

This is the #1 thing to watch for spyware. To survive a reboot, ANY program
on macOS MUST register a LaunchDaemon or LaunchAgent (or use cron/login items).
Pegasus, FinFisher, and Candiru all use this mechanism.

Scans every 30 seconds. On first run, all existing items are baselined.
Any new plist after that triggers a HIGH or CRITICAL alert.
"""
from __future__ import annotations

import asyncio
import logging
import plistlib
from pathlib import Path
from typing import TYPE_CHECKING

from src.core.event import EventType, SecurityEvent, Severity
from src.detection.threat_intel import PERSISTENCE_PATHS, score_persistence_item

if TYPE_CHECKING:
    from src.api.ws_manager import WSManager
    from src.storage.database import Database

logger = logging.getLogger(__name__)
INTERVAL = 30   # seconds


def _read_plist(path: Path) -> dict:
    try:
        with open(path, "rb") as f:
            return plistlib.load(f)
    except Exception:
        return {}


def _extract_binary(plist: dict) -> str:
    """Extract the program binary path from a LaunchDaemon plist."""
    prog = plist.get("Program", "")
    if prog:
        return prog
    args = plist.get("ProgramArguments", [])
    return args[0] if args else ""


class PersistenceMonitor:
    def __init__(self, db: "Database", ws: "WSManager"):
        self._db      = db
        self._ws      = ws
        self._known:  set[str] = set()   # known plist paths

    async def run(self):
        # Baseline all existing launch items silently
        for plist_path in self._all_plists():
            self._known.add(str(plist_path))
        logger.info("Persistence monitor: baselined %d launch items", len(self._known))

        while True:
            await asyncio.sleep(INTERVAL)
            await self._scan()

    def _all_plists(self):
        for folder in PERSISTENCE_PATHS:
            if not folder.exists():
                continue
            yield from folder.glob("*.plist")

    async def _scan(self):
        for plist_path in self._all_plists():
            key = str(plist_path)
            if key in self._known:
                continue

            # New item found
            self._known.add(key)
            plist  = _read_plist(plist_path)
            binary = _extract_binary(plist)
            score, reasons = score_persistence_item(key, binary)

            severity = (
                Severity.CRITICAL if score >= 7 else
                Severity.HIGH     if score >= 4 else
                Severity.MEDIUM
            )

            label = plist.get("Label", plist_path.stem)
            await self._emit(SecurityEvent(
                event_type  = EventType.NEW_PERSISTENCE,
                description = f"NEW PERSISTENCE ITEM: {label} → {binary or '(unknown binary)'}",
                severity    = severity,
                source      = "persistence_monitor",
                data        = {
                    "plist_path":  key,
                    "label":       label,
                    "binary":      binary,
                    "score":       score,
                    "reasons":     reasons,
                    "run_at_load": plist.get("RunAtLoad", False),
                    "keep_alive":  plist.get("KeepAlive", False),
                },
            ))
            logger.warning("New persistence item detected: %s → %s", label, binary)

    async def _emit(self, event: SecurityEvent):
        await self._db.save_event(event)
        await self._ws.broadcast(event.to_dict())
