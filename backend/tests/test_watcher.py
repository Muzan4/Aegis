"""Unit tests for Aegis IMAP Inbox Watcher and /watcher/* API routes."""

from __future__ import annotations

import imaplib
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from backend.core import watcher as watcher_module
from backend.core.watcher import InboxWatcher
from backend.main import (
    WatcherStartRequest,
    watcher_alert_detail,
    watcher_alerts,
    watcher_poll_now,
    watcher_start,
    watcher_status,
    watcher_stop,
)

SAMPLE_EML = (
    b"From: Security Alert <alerts@paypa1-demo.example>\r\n"
    b"To: victim@example.com\r\n"
    b"Subject: Urgent: Verify your account immediately\r\n"
    b"Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"\r\n"
    b"<html><body><p>Click <a href='http://paypa1-demo.example/login'>https://paypal.com</a> now.</p></body></html>"
)


def _make_mock_imap(uids: list[bytes], raw_eml: bytes = SAMPLE_EML) -> MagicMock:
    conn = MagicMock()
    conn.login.return_value = ("OK", [b"Logged in"])
    conn.select.return_value = ("OK", [b"1"])

    def _uid(command: str, *args):
        cmd = command.upper()
        if cmd == "SEARCH":
            return ("OK", [b" ".join(uids)])
        if cmd == "FETCH":
            return ("OK", [(b"1 (BODY.PEEK[] {123})", raw_eml), b")"])
        return ("NO", [])

    conn.uid.side_effect = _uid
    conn.logout.return_value = ("BYE", [b"Logged out"])
    return conn


def test_watcher_uses_body_peek_and_deduplicates_uids(monkeypatch) -> None:
    w = InboxWatcher()
    mock_conn = _make_mock_imap([b"101", b"102"])
    monkeypatch.setattr(imaplib, "IMAP4_SSL", lambda *args, **kwargs: mock_conn)

    # Simulate running state without spawning background loop
    with w._lock:
        w._host = "imap.gmail.com"
        w._email = "analyst@example.com"
        w._password = "abcd efgh ijkl mnop"
        w._status = "running"

    w.poll_once()

    # Verify read-only INBOX selection and BODY.PEEK[] fetch
    mock_conn.select.assert_called_with("INBOX", readonly=True)
    fetch_calls = [c for c in mock_conn.uid.call_args_list if c.args[0].upper() == "FETCH"]
    assert len(fetch_calls) == 2
    for call in fetch_calls:
        assert call.args[2] == "(BODY.PEEK[])"

    alerts = w.list_alerts()
    assert len(alerts) == 2
    assert w.get_status()["scanned_count"] == 2

    first_detail = w.get_alert(alerts[0]["id"])
    assert first_detail is not None
    assert first_detail["source"] == "imap_watcher"
    assert first_detail["summary"]["score"] >= 0

    # Second poll with same UIDs should not re-analyze
    w.poll_once()
    assert w.get_status()["scanned_count"] == 2
    assert len(w.list_alerts()) == 2

    # Stop clears password from RAM
    status_after_stop = w.stop()
    assert status_after_stop["status"] == "stopped"
    assert w._password == ""


def test_watcher_endpoints_start_auth_error_and_alerts(monkeypatch) -> None:
    fresh_watcher = InboxWatcher()
    monkeypatch.setattr(watcher_module, "inbox_watcher", fresh_watcher)
    import backend.main as main_module

    monkeypatch.setattr(main_module, "inbox_watcher", fresh_watcher)

    # 1. Invalid credentials -> 401
    bad_conn = MagicMock()
    bad_conn.login.side_effect = imaplib.IMAP4.error("Invalid credentials")
    monkeypatch.setattr(imaplib, "IMAP4_SSL", lambda *args, **kwargs: bad_conn)

    with pytest.raises(HTTPException) as exc_info:
        watcher_start(
            WatcherStartRequest(
                host="imap.gmail.com",
                email="user@gmail.com",
                app_password="wrong-password",
                poll_interval_sec=15,
            )
        )
    assert exc_info.value.status_code == 401
    assert "authentication failed" in exc_info.value.detail.lower()

    # 2. Valid credentials -> starts, polls, returns alerts & full detail
    good_conn = _make_mock_imap([b"501"])
    monkeypatch.setattr(imaplib, "IMAP4_SSL", lambda *args, **kwargs: good_conn)

    start_res = watcher_start(
        WatcherStartRequest(
            host="imap.gmail.com",
            email="analyst@gmail.com",
            app_password="abcdefghijklmnop",
            poll_interval_sec=15,
        )
    )
    assert start_res["status"] == "running"

    # Trigger deterministic poll
    poll_res = watcher_poll_now()
    assert poll_res["status"] == "running"

    status_res = watcher_status()
    assert status_res["masked_email"] == "a***t@gmail.com"
    assert "app_password" not in status_res

    alerts = watcher_alerts()
    assert len(alerts) >= 1
    alert_id = alerts[0]["id"]

    detail = watcher_alert_detail(alert_id)
    assert detail["source"] == "imap_watcher"

    with pytest.raises(HTTPException) as missing_exc:
        watcher_alert_detail("nonexistent-id")
    assert missing_exc.value.status_code == 404

    stop_res = watcher_stop()
    assert stop_res["status"] == "stopped"
    assert fresh_watcher._password == ""
