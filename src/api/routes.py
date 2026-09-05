"""
FastAPI routes — REST API + WebSocket for the Sentinel dashboard.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import psutil
from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from src.monitors.system_monitor import get_latest_metrics

if TYPE_CHECKING:
    from src.api.ws_manager import WSManager
    from src.storage.database import Database

logger   = logging.getLogger(__name__)
router   = APIRouter()

# Injected at startup
_db: "Database | None" = None
_ws: "WSManager | None" = None


def init(db: "Database", ws: "WSManager"):
    global _db, _ws
    _db, _ws = db, ws


# ── Health ────────────────────────────────────────────────────────────────────

@router.get("/api/health")
async def health():
    return {"status": "ok"}


# ── Events ────────────────────────────────────────────────────────────────────

@router.get("/api/events")
async def get_events(
    limit:        int = Query(default=200, ge=1, le=1000),
    min_severity: int = Query(default=1,   ge=1, le=4),
    event_type:   str = Query(default="",  max_length=64),
):
    return await _db.get_events(
        limit=limit,
        min_severity=min_severity,
        event_type=event_type or None,
    )


@router.get("/api/events/counts")
async def get_event_counts():
    return await _db.get_event_counts()


# ── Metrics ───────────────────────────────────────────────────────────────────

@router.get("/api/metrics")
async def get_metrics():
    return get_latest_metrics()


@router.get("/api/metrics/history")
async def get_metrics_history(minutes: int = Query(default=30, ge=1, le=1440)):
    return await _db.get_metrics_history(minutes=minutes)


# ── Live system snapshot ──────────────────────────────────────────────────────

@router.get("/api/processes")
async def get_processes():
    procs = []
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent",
                                   "memory_percent", "status"]):
        try:
            procs.append(p.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return sorted(procs, key=lambda x: x.get("cpu_percent") or 0, reverse=True)[:50]


@router.get("/api/connections")
async def get_connections():
    results = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if not c.raddr:
                continue
            proc_name = "unknown"
            try:
                if c.pid:
                    proc_name = psutil.Process(c.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            results.append({
                "pid":       c.pid,
                "process":   proc_name,
                "status":    c.status,
                "laddr":     f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                "raddr":     f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                "rip":       c.raddr.ip,
                "rport":     c.raddr.port,
            })
    except psutil.AccessDenied:
        pass
    return results


@router.get("/api/status")
async def get_status():
    counts  = await _db.get_event_counts()
    metrics = get_latest_metrics()

    # Derive overall threat level
    if counts["critical"] > 0:
        level, color = "CRITICAL", "red"
    elif counts["high"] > 0:
        level, color = "ELEVATED", "orange"
    elif counts["medium"] > 0:
        level, color = "GUARDED", "yellow"
    else:
        level, color = "NORMAL", "green"

    return {
        "threat_level": level,
        "color":        color,
        "event_counts": counts,
        "metrics":      metrics,
    }


# ── WebSocket ─────────────────────────────────────────────────────────────────

@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await _ws.connect(websocket)
    try:
        while True:
            await websocket.receive_text()   # keep alive; client can send pings
    except WebSocketDisconnect:
        _ws.disconnect(websocket)
    except Exception:
        _ws.disconnect(websocket)
