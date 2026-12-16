"""Lightweight IMAP Watcher service that delegates analysis to Hugging Face Spaces."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any

# Default to the hosted HF Spaces analyzer if not overridden
os.environ.setdefault("ANALYZER_API_URL", "https://muzanzz-aegis-api.hf.space")

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.core.watcher import (
    DEFAULT_IMAP_HOST,
    DEFAULT_POLL_INTERVAL_SEC,
    IMAPAuthError,
    IMAPConnectionError,
    inbox_watcher,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    inbox_watcher.configure_from_env()
    try:
        yield
    finally:
        inbox_watcher.stop(clear_alerts=False)


app = FastAPI(
    title="Aegis IMAP Watcher Service",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class WatcherStartRequest(BaseModel):
    host: str = Field(default=DEFAULT_IMAP_HOST)
    email: str = Field(min_length=3)
    app_password: str = Field(min_length=1)
    poll_interval_sec: int = Field(default=DEFAULT_POLL_INTERVAL_SEC, ge=5, le=3600)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/watcher/status")
def watcher_status() -> dict[str, Any]:
    return inbox_watcher.get_status()


@app.post("/watcher/start")
def watcher_start(payload: WatcherStartRequest) -> dict[str, Any]:
    try:
        return inbox_watcher.start(
            email_addr=payload.email,
            app_password=payload.app_password,
            host=payload.host,
            poll_interval_sec=payload.poll_interval_sec,
        )
    except IMAPAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except IMAPConnectionError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/watcher/stop")
def watcher_stop() -> dict[str, Any]:
    return inbox_watcher.stop(clear_alerts=False)


@app.post("/watcher/poll")
def watcher_poll_now() -> dict[str, Any]:
    status = inbox_watcher.get_status()
    if status["status"] == "stopped":
        raise HTTPException(status_code=400, detail="Watcher is stopped. Start it before polling.")
    return inbox_watcher.poll_once()


@app.get("/watcher/alerts")
def watcher_alerts() -> list[dict[str, Any]]:
    return inbox_watcher.list_alerts()


@app.get("/watcher/alerts/{alert_id}")
def watcher_alert_detail(alert_id: str) -> dict[str, Any]:
    alert = inbox_watcher.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Watcher alert '{alert_id}' not found.")
    return alert
