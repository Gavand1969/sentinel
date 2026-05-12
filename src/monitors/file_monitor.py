"""
File integrity monitor — hashes critical files on startup, then polls for changes.

Files watched:
  /etc/hosts, /etc/passwd, /etc/sudoers, ~/.ssh/authorized_keys,
  ~/.bashrc, ~/.zshrc, ~/.profile

A change to any of these is a high-severity event because:
  - Pegasus and similar spyware modify /etc/hosts to redirect traffic
  - Backdoors add SSH keys to authorized_keys
  - Malware adds persistence to shell profiles
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
from pathlib import Path
from typing import TYPE_CHECKING

from src.core.event import EventType, SecurityEvent, Severity
from src.detection.threat_intel import INTEGRITY_FILES

if TYPE_CHECKING:
    from src.api.ws_manager import WSManager
    from src.storage.database import Database

logger = logging.getLogger(__name__)
INTERVAL = 60   # seconds


def _sha256(path: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None


class FileMonitor:
    def __init__(self, db: "Database", ws: "WSManager"):
        self._db       = db
        self._ws       = ws
        self._baseline: dict[str, str] = {}   # path → sha256

    async def run(self):
        # Hash all watched files at startup
        for path in INTEGRITY_FILES:
            h = _sha256(path)
            if h:
                self._baseline[str(path)] = h
        logger.info("File integrity monitor: baseline set for %d files", len(self._baseline))

        while True:
            await asyncio.sleep(INTERVAL)
            await self._check()

    async def _check(self):
        for path in INTEGRITY_FILES:
            key     = str(path)
            current = _sha256(path)
            if current is None:
                continue

            if key not in self._baseline:
                # New file appeared in a watched location
                self._baseline[key] = current
                await self._emit(SecurityEvent(
                    event_type  = EventType.SUSPICIOUS_FILE,
                    description = f"New file appeared in sensitive location: {path}",
                    severity    = Severity.HIGH,
                    source      = "file_monitor",
                    data        = {"path": key, "sha256": current},
                ))
            elif current != self._baseline[key]:
                old = self._baseline[key]
                self._baseline[key] = current
                await self._emit(SecurityEvent(
                    event_type  = EventType.FILE_CHANGED,
                    description = f"Critical file modified: {path}",
                    severity    = Severity.CRITICAL if "hosts" in key or "authorized_keys" in key
                                  else Severity.HIGH,
                    source      = "file_monitor",
                    data        = {"path": key, "old_hash": old, "new_hash": current},
                ))
                logger.warning("File integrity violation: %s", path)

    async def _emit(self, event: SecurityEvent):
        await self._db.save_event(event)
        await self._ws.broadcast(event.to_dict())
