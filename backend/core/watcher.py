"""Background IMAP Inbox Watcher for Aegis (zero external dependencies)."""

from __future__ import annotations

import imaplib
import os
import ssl
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

ANALYZER_API_URL = os.getenv("ANALYZER_API_URL", "").rstrip("/")


def _analyze_email(raw_bytes: bytes) -> dict[str, Any]:
    """Run local analysis or forward to a remote Aegis analyzer API."""
    if ANALYZER_API_URL:
        import httpx

        resp = httpx.post(
            f"{ANALYZER_API_URL}/analyze",
            files={"file": ("email.eml", raw_bytes, "message/rfc822")},
            timeout=60.0,
        )
        resp.raise_for_status()
        return resp.json()

    from backend.core.analyzer import run_analysis

    return run_analysis(raw_bytes, trace_redirects=False)

DEFAULT_IMAP_HOST = "imap.gmail.com"
DEFAULT_POLL_INTERVAL_SEC = 15
MAX_ALERTS_BUFFER = 25


class IMAPAuthError(Exception):
    """Raised when IMAP login fails due to invalid credentials."""


class IMAPConnectionError(Exception):
    """Raised when the IMAP server cannot be reached or SSL fails."""


def mask_email(email_addr: str) -> str:
    """Return a masked email string for safe status display."""
    cleaned = (email_addr or "").strip()
    if "@" not in cleaned:
        return cleaned
    local, domain = cleaned.split("@", 1)
    if len(local) <= 2:
        masked_local = f"{local[0]}***" if local else "***"
    else:
        masked_local = f"{local[0]}***{local[-1]}"
    return f"{masked_local}@{domain}"


class InboxWatcher:
    """Singleton-style manager for background IMAP SSL polling."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._poll_lock = threading.Lock()
        self._status: str = "stopped"  # "stopped" | "running" | "error"
        self._host: str = os.getenv("IMAP_HOST", DEFAULT_IMAP_HOST) or DEFAULT_IMAP_HOST
        self._email: str = ""
        self._password: str = ""  # Kept strictly in RAM; never logged or persisted
        self._poll_interval_sec: int = DEFAULT_POLL_INTERVAL_SEC
        self._last_checked_utc: str | None = None
        self._scanned_count: int = 0
        self._error_message: str | None = None
        self._seen_uids: set[str] = set()
        self._alerts: deque[dict[str, Any]] = deque(maxlen=MAX_ALERTS_BUFFER)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @staticmethod
    def _connect_and_login(host: str, email_addr: str, password: str) -> imaplib.IMAP4_SSL:
        """Open an IMAP4_SSL connection, authenticate, and select INBOX read-only."""
        try:
            ctx = ssl.create_default_context()
            conn = imaplib.IMAP4_SSL(host, 993, ssl_context=ctx, timeout=15)
        except Exception as exc:
            raise IMAPConnectionError(f"Could not connect to IMAP server '{host}': {exc}") from exc

        try:
            conn.login(email_addr, password)
        except imaplib.IMAP4.error as exc:
            try:
                conn.logout()
            except Exception:
                pass
            raise IMAPAuthError("IMAP authentication failed. Check email and 16-char App Password.") from exc
        except Exception as exc:
            try:
                conn.logout()
            except Exception:
                pass
            raise IMAPConnectionError(f"IMAP login error: {exc}") from exc

        try:
            typ, _ = conn.select("INBOX", readonly=True)
            if typ != "OK":
                raise IMAPConnectionError("Failed to select INBOX.")
        except IMAPConnectionError:
            try:
                conn.logout()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.logout()
            except Exception:
                pass
            raise IMAPConnectionError(f"Could not select INBOX: {exc}") from exc

        return conn

    def start(
        self,
        email_addr: str,
        app_password: str,
        host: str | None = None,
        poll_interval_sec: int = DEFAULT_POLL_INTERVAL_SEC,
    ) -> dict[str, Any]:
        """Validate IMAP credentials immediately and start background polling."""
        target_host = (host or DEFAULT_IMAP_HOST).strip() or DEFAULT_IMAP_HOST
        target_email = (email_addr or "").strip()
        target_password = app_password or ""
        interval = max(5, min(3600, int(poll_interval_sec or DEFAULT_POLL_INTERVAL_SEC)))

        if not target_email or not target_password:
            raise IMAPAuthError("Email address and App Password are required.")

        # Test login synchronously before spawning the background thread
        conn = self._connect_and_login(target_host, target_email, target_password)
        try:
            conn.logout()
        except Exception:
            pass

        # Stop any existing worker cleanly
        self.stop(clear_alerts=False)

        with self._lock:
            self._host = target_host
            self._email = target_email
            self._password = target_password
            self._poll_interval_sec = interval
            self._status = "running"
            self._error_message = None
            self._stop_event.clear()

            thread = threading.Thread(
                target=self._run_loop,
                name="aegis-imap-watcher",
                daemon=True,
            )
            self._thread = thread
            thread.start()

        return self.get_status()

    def stop(self, clear_alerts: bool = False) -> dict[str, Any]:
        """Stop background polling and clear the in-memory password."""
        with self._lock:
            self._stop_event.set()
            thread = self._thread
            self._thread = None
            self._password = ""
            self._status = "stopped"
            self._error_message = None
            if clear_alerts:
                self._alerts.clear()
                self._seen_uids.clear()
                self._scanned_count = 0

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.5)

        return self.get_status()

    def configure_from_env(self) -> None:
        """Auto-start watcher if IMAP_EMAIL and IMAP_APP_PASSWORD are set in env."""
        env_email = os.getenv("IMAP_EMAIL", "").strip()
        env_password = os.getenv("IMAP_APP_PASSWORD", "")
        env_host = os.getenv("IMAP_HOST", DEFAULT_IMAP_HOST).strip() or DEFAULT_IMAP_HOST
        if not env_email or not env_password:
            return

        try:
            self.start(
                email_addr=env_email,
                app_password=env_password,
                host=env_host,
                poll_interval_sec=DEFAULT_POLL_INTERVAL_SEC,
            )
        except Exception as exc:
            with self._lock:
                self._host = env_host
                self._email = env_email
                self._password = ""
                self._status = "error"
                self._error_message = str(exc)

    def _run_loop(self) -> None:
        """Background daemon loop polling IMAP on the configured interval."""
        while not self._stop_event.is_set():
            self._poll_once()
            with self._lock:
                interval = self._poll_interval_sec
            if self._stop_event.wait(timeout=interval):
                break

    def poll_once(self) -> dict[str, Any]:
        """Trigger an immediate poll cycle (used by API 'Poll Now')."""
        self._poll_once()
        return self.get_status()

    def _poll_once(self) -> None:
        """Connect to IMAP, fetch unseen messages via BODY.PEEK[], and analyze them."""
        with self._poll_lock:
            self._poll_once_locked()

    def _poll_once_locked(self) -> None:
        """Serialized poll implementation."""
        with self._lock:
            if self._status == "stopped" or not self._email or not self._password:
                return
            host = self._host
            email_addr = self._email
            password = self._password

        conn: imaplib.IMAP4_SSL | None = None
        try:
            conn = self._connect_and_login(host, email_addr, password)
            typ, data = conn.uid("search", None, "UNSEEN")
            if typ != "OK":
                raise IMAPConnectionError("IMAP UID SEARCH UNSEEN failed.")

            raw_uids = data[0].split() if data and data[0] else []
            uids = [u.decode("ascii", errors="ignore") for u in raw_uids if u]

            with self._lock:
                new_uids = [u for u in uids if u not in self._seen_uids]

            # Process up to 25 most recent unseen messages per cycle
            for uid in new_uids[-MAX_ALERTS_BUFFER:]:
                if self._stop_event.is_set():
                    break

                ftyp, fdata = conn.uid("fetch", uid, "(BODY.PEEK[])")
                if ftyp != "OK" or not fdata:
                    continue

                raw_bytes: bytes | None = None
                for item in fdata:
                    if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
                        raw_bytes = bytes(item[1])
                        break

                if not raw_bytes:
                    continue

                analysis = _analyze_email(raw_bytes)
                analysis["source"] = "imap_watcher"

                alert_id = uuid.uuid4().hex[:12]
                summary = {
                    "id": alert_id,
                    "received_at": analysis.get("analyzed_at")
                    or datetime.now(timezone.utc).isoformat(),
                    "subject": analysis.get("headers", {}).get("subject") or "(No Subject)",
                    "from": analysis.get("headers", {}).get("from") or "Unknown",
                    "risk_score": analysis.get("summary", {}).get("score", 0),
                    "risk_band": analysis.get("summary", {}).get("risk_band", "Low"),
                    "rule_count": len(analysis.get("rules", [])),
                }

                with self._lock:
                    self._seen_uids.add(uid)
                    self._alerts.appendleft({"summary": summary, "analysis": analysis})
                    self._scanned_count += 1

            with self._lock:
                if self._status != "stopped":
                    self._status = "running"
                    self._error_message = None
                self._last_checked_utc = datetime.now(timezone.utc).isoformat()

        except (IMAPAuthError, IMAPConnectionError) as exc:
            with self._lock:
                if self._status != "stopped":
                    self._status = "error"
                    self._error_message = str(exc)
        except Exception as exc:
            with self._lock:
                if self._status != "stopped":
                    self._status = "error"
                    self._error_message = f"IMAP poll error: {exc}"
        finally:
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass

    def get_status(self) -> dict[str, Any]:
        """Return safe watcher status without ever exposing the password."""
        with self._lock:
            return {
                "status": self._status,
                "host": self._host,
                "email": self._email,
                "masked_email": mask_email(self._email) if self._email else "",
                "poll_interval_sec": self._poll_interval_sec,
                "scanned_count": self._scanned_count,
                "last_checked_utc": self._last_checked_utc,
                "error_message": self._error_message,
                "alert_count": len(self._alerts),
            }

    def list_alerts(self) -> list[dict[str, Any]]:
        """Return summaries of watcher-analyzed emails (newest first)."""
        with self._lock:
            return [dict(entry["summary"]) for entry in self._alerts]

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        """Return the full AnalysisResult payload for a given alert ID."""
        with self._lock:
            for entry in self._alerts:
                if entry["summary"]["id"] == alert_id:
                    return dict(entry["analysis"])
        return None


inbox_watcher = InboxWatcher()
