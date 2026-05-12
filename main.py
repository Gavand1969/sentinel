"""
Sentinel — Endpoint Security Monitor
Run: python main.py
Dashboard: http://localhost:8765
"""
from __future__ import annotations

import asyncio
import logging
import platform
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from rich.console import Console
from rich.panel import Panel

from src.alerts.notifier import Notifier
from src.api.routes import init as init_routes, router
from src.api.ws_manager import WSManager
from src.detection.ml_detector import MLDetector
from src.monitors.file_monitor import FileMonitor
from src.monitors.network_monitor import NetworkMonitor
from src.monitors.persistence_monitor import PersistenceMonitor
from src.monitors.process_monitor import ProcessMonitor
from src.monitors.system_monitor import SystemMonitor
from src.storage.database import Database

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    datefmt="%H:%M:%S",
)
logger  = logging.getLogger("sentinel")
console = Console()

HOST = "127.0.0.1"   # localhost only — do NOT expose to 0.0.0.0 in production
PORT = 8765
BASE = Path(__file__).parent


def _banner():
    console.print(Panel.fit(
        f"[bold cyan]Sentinel[/bold cyan]  [dim]Endpoint Security Monitor[/dim]\n"
        f"[dim]Platform:[/dim] {platform.system()} {platform.release()}  "
        f"[dim]Python:[/dim] {platform.python_version()}\n"
        f"[bold green]Dashboard →[/bold green] http://{HOST}:{PORT}",
        border_style="cyan",
        padding=(0, 2),
    ))


def create_app() -> FastAPI:
    app = FastAPI(title="Sentinel", docs_url=None, redoc_url=None)

    # Serve static files
    app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

    @app.get("/")
    async def dashboard():
        return FileResponse(BASE / "static" / "index.html")

    app.include_router(router)
    return app


async def run_monitors(db: Database, ws: WSManager, notifier: Notifier):
    ml = MLDetector()

    monitors = [
        ProcessMonitor(db, ws).run(),
        NetworkMonitor(db, ws).run(),
        SystemMonitor(db, ws, ml).run(),
        FileMonitor(db, ws).run(),
        PersistenceMonitor(db, ws).run(),
    ]

    # Patch notifier into the WS broadcast chain
    original_broadcast = ws.broadcast
    async def _broadcast_with_notify(payload):
        await original_broadcast(payload)
        if isinstance(payload, dict) and "severity" in payload:
            from src.core.event import SecurityEvent, Severity, EventType
            try:
                sev = Severity(payload["severity"])
                ev  = SecurityEvent(
                    event_type  = payload["event_type"],
                    description = payload["description"],
                    severity    = sev,
                    source      = payload["source"],
                )
                notifier.notify(ev)
            except Exception:
                pass
    ws.broadcast = _broadcast_with_notify

    logger.info("All monitors starting…")
    await asyncio.gather(*monitors)


async def startup(app: FastAPI):
    db       = Database()
    ws       = WSManager()
    notifier = Notifier()

    await db.connect()
    init_routes(db, ws)

    # Store references for graceful shutdown
    app.state.db = db

    # Launch monitors as background task
    asyncio.create_task(run_monitors(db, ws, notifier))
    logger.info("Sentinel is running — dashboard at http://%s:%d", HOST, PORT)


async def shutdown(app: FastAPI):
    if hasattr(app.state, "db"):
        await app.state.db.close()
    logger.info("Sentinel shut down cleanly")


if __name__ == "__main__":
    _banner()

    application = create_app()
    application.add_event_handler("startup",  lambda: asyncio.ensure_future(startup(application)))
    application.add_event_handler("shutdown", lambda: asyncio.ensure_future(shutdown(application)))

    uvicorn.run(
        application,
        host=HOST,
        port=PORT,
        log_level="warning",   # suppress uvicorn access logs; sentinel has its own
        access_log=False,
    )
