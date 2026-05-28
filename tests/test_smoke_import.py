"""
Smoke test — every module must import without side effects.

If this fails, the app is broken at the most basic level: a fresh checkout
won't even start. This is the cheapest regression net we have.
"""
from __future__ import annotations

import importlib


MODULES = [
    "src.core.event",
    "src.detection.threat_intel",
    "src.detection.ml_detector",
    "src.storage.database",
    "src.alerts.notifier",
    "src.api.routes",
    "src.api.ws_manager",
    "src.monitors.process_monitor",
    "src.monitors.network_monitor",
    "src.monitors.system_monitor",
    "src.monitors.file_monitor",
    "src.monitors.persistence_monitor",
]


def test_all_modules_import():
    for mod in MODULES:
        importlib.import_module(mod)


def test_create_fastapi_app():
    """Make sure the FastAPI app factory wires up without errors."""
    from main import create_app
    app = create_app()
    routes = {r.path for r in app.routes}
    # Spot-check key endpoints exist
    assert "/" in routes
    assert "/api/health" in routes
    assert "/api/events" in routes
    assert "/api/status" in routes
