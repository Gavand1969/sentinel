"""
Alert notifier — desktop notifications + rate limiting so you don't get spammed.
HIGH and CRITICAL events trigger an OS notification.
CRITICAL events also print a bold red warning to the terminal.
"""
from __future__ import annotations

import logging
import time
from collections import defaultdict

from rich.console import Console

from src.core.event import SecurityEvent, Severity

logger  = logging.getLogger(__name__)
console = Console()

# Don't fire the same alert more than once per N seconds
COOLDOWN = 120   # seconds


class Notifier:
    def __init__(self):
        self._last_fired: dict[str, float] = defaultdict(float)

    def notify(self, event: SecurityEvent):
        if event.severity < Severity.HIGH:
            return

        # Rate limit by event_type
        now = time.time()
        if now - self._last_fired[event.event_type] < COOLDOWN:
            return
        self._last_fired[event.event_type] = now

        # Terminal output
        color = "bold red" if event.severity == Severity.CRITICAL else "bold yellow"
        console.print(f"\n[{color}]{'⚠ CRITICAL' if event.severity == Severity.CRITICAL else '⚡ HIGH'}: "
                      f"{event.description}[/{color}]")

        # OS desktop notification
        try:
            from plyer import notification
            notification.notify(
                title   = f"Sentinel — {event.severity.name}",
                message = event.description[:250],
                timeout = 12,
            )
        except Exception as e:
            logger.debug("Desktop notification unavailable: %s", e)
