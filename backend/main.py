"""FastAPI application for Aegis (PS 01)."""

from __future__ import annotations

import base64
import binascii
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.core.analyzer import run_analysis
from backend.core.decloak import _decode_qr_from_bytes
from backend.core.nlp import init_nlp_model
from backend.core.urls import analyze_urls
from backend.core.watcher import (
    DEFAULT_IMAP_HOST,
    DEFAULT_POLL_INTERVAL_SEC,
    IMAPAuthError,
    IMAPConnectionError,
    inbox_watcher,
)

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

SAMPLE_CATALOG: dict[str, dict[str, str]] = {
    "01_clean_newsletter.eml": {
        "title": "Clean Tech Newsletter",
        "description": "Legitimate weekly digest with valid SPF/DKIM/DMARC alignment and zero manipulation.",
        "expected_risk": "Low",
    },
    "02_spoofed_bank_alert.eml": {
        "title": "Spoofed Bank Alert",
        "description": "SPF/DMARC fail, Reply-To mismatch, and lookalike banking domain.",
        "expected_risk": "High",
    },
    "03_quishing_invoice.eml": {
        "title": "Quishing Invoice (QR)",
        "description": "Embedded QR code pointing to lookalike domain paypa1-demo.example.",
        "expected_risk": "High",
    },
    "04_cloaked_tracking.eml": {
        "title": "Cloaked Tracking Email",
        "description": "Zero-width Unicode obfuscation, hidden CSS text, and 1x1 tracking pixel.",
        "expected_risk": "Medium",
    },
    "05_clean_header_bec.eml": {
        "title": "Executive Wire BEC",
        "description": "Clean SPF/DKIM/DMARC headers & zero links, but high-urgency executive wire-transfer BEC.",
        "expected_risk": "High",
    },
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_nlp_model()
    inbox_watcher.configure_from_env()
    try:
        yield
    finally:
        inbox_watcher.stop(clear_alerts=False)


app = FastAPI(
    title="Aegis API",
    description="Forensic Email & Phishing Analysis Engine (PS 01)",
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


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze")
async def analyze_email_endpoint(
    request: Request,
    file: UploadFile | None = File(default=None),
    raw_email: str | None = Form(default=None),
    trace_redirects: bool = Query(default=False),
) -> dict[str, Any]:
    """Analyze an uploaded .eml file or raw pasted email text."""
    raw_bytes: bytes | None = None

    if file is not None:
        raw_bytes = await file.read()
    elif raw_email is not None and raw_email.strip():
        raw_bytes = raw_email.encode("utf-8", errors="replace")
    else:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            body = await request.json()
            text_val = body.get("raw_email", "")
            if isinstance(text_val, str) and text_val.strip():
                raw_bytes = text_val.encode("utf-8", errors="replace")
                if "trace_redirects" in body:
                    trace_redirects = bool(body["trace_redirects"])

    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Provide either an .eml file upload or raw_email text.")

    return run_analysis(raw_bytes, trace_redirects=trace_redirects)


@app.get("/samples")
def list_samples() -> list[dict[str, str]]:
    """List available synthetic .eml test samples."""
    if not SAMPLES_DIR.exists():
        return []
    items: list[dict[str, str]] = []
    for path in sorted(SAMPLES_DIR.glob("*.eml")):
        meta = SAMPLE_CATALOG.get(
            path.name,
            {
                "title": path.stem.replace("_", " ").title(),
                "description": "Synthetic .eml test sample",
                "expected_risk": "Unknown",
            },
        )
        items.append(
            {
                "name": path.name,
                "title": meta["title"],
                "description": meta["description"],
                "expected_risk": meta["expected_risk"],
            }
        )
    return items


@app.get("/samples/{name}")
def analyze_sample(name: str, trace_redirects: bool = Query(default=False)) -> dict[str, Any]:
    """Analyze one of the preloaded synthetic .eml samples directly."""
    safe_name = Path(name).name
    sample_path = SAMPLES_DIR / safe_name
    if not sample_path.exists() or not sample_path.is_file():
        raise HTTPException(status_code=404, detail=f"Sample '{safe_name}' not found.")
    raw_bytes = sample_path.read_bytes()
    result = run_analysis(raw_bytes, trace_redirects=trace_redirects)
    result["sample_name"] = safe_name
    return result


MAX_QR_SCAN_IMAGES = 10
MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024


class ImageQrScanItem(BaseModel):
    id: str = Field(min_length=1, max_length=256)
    data_b64: str = Field(min_length=1)


class ScanImagesQrRequest(BaseModel):
    images: list[ImageQrScanItem] = Field(default_factory=list, max_length=MAX_QR_SCAN_IMAGES)


def _extract_qr_risk_reasons(finding: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if finding.get("lookalike_match"):
        lm = finding["lookalike_match"]
        reasons.append(f"Lookalike domain impersonating {lm['brand']} ({lm.get('brand_domain', '')})")
    if finding.get("is_punycode") or finding.get("has_homoglyphs"):
        reasons.append("Punycode or Unicode homoglyph spoofing detected")
    if finding.get("userinfo_spoof"):
        reasons.append(f"URL authority '@' spoof ({finding.get('userinfo_prefix', '')})")
    if finding.get("subdomain_brand_stuffing"):
        sbs = finding["subdomain_brand_stuffing"]
        reasons.append(f"Brand name '{sbs['brand']}' stuffed into subdomain")
    if finding.get("is_ip_host"):
        reasons.append("Raw IP address host instead of a domain name")
    if finding.get("dangerous_scheme"):
        reasons.append(f"Dangerous URL scheme ({finding['dangerous_scheme']}:)")
    if finding.get("is_shortener"):
        reasons.append("URL shortener obscures final destination")
    if finding.get("is_tunnel_host"):
        reasons.append("Ephemeral tunneling host commonly used in phishing kits")
    if finding.get("unwrapped_urls"):
        reasons.append("Open-redirect or wrapped destination URL")
    if finding.get("non_standard_port"):
        reasons.append(f"Non-standard port ({finding['non_standard_port']})")
    return reasons


@app.post("/scan-images-qr")
def scan_images_qr(payload: ScanImagesQrRequest) -> dict[str, list[dict[str, Any]]]:
    """Decode QR codes from base64-encoded images in memory and check extracted URLs."""
    results: list[dict[str, Any]] = []

    for item in payload.images[:MAX_QR_SCAN_IMAGES]:
        b64_str = item.data_b64.strip()
        if "," in b64_str and b64_str.lower().startswith("data:"):
            b64_str = b64_str.split(",", 1)[1]

        try:
            raw_bytes = base64.b64decode(b64_str, validate=True)
        except (binascii.Error, ValueError):
            results.append(
                {
                    "id": item.id,
                    "has_qr": False,
                    "decoded_url": None,
                    "is_suspicious": False,
                    "risk_reasons": ["Invalid base64 image data"],
                    "destination_host": None,
                }
            )
            continue

        if len(raw_bytes) > MAX_QR_IMAGE_BYTES:
            results.append(
                {
                    "id": item.id,
                    "has_qr": False,
                    "decoded_url": None,
                    "is_suspicious": False,
                    "risk_reasons": ["Image exceeds 5 MB limit"],
                    "destination_host": None,
                }
            )
            continue

        decoded_list = _decode_qr_from_bytes(raw_bytes)
        if not decoded_list:
            results.append(
                {
                    "id": item.id,
                    "has_qr": False,
                    "decoded_url": None,
                    "is_suspicious": False,
                    "risk_reasons": [],
                    "destination_host": None,
                }
            )
            continue

        decoded_url = decoded_list[0]
        url_findings = analyze_urls("", "", qr_urls=[decoded_url], trace_redirects=False)
        finding = url_findings[0] if url_findings else {}
        destination_host = finding.get("host") or None
        risk_reasons = _extract_qr_risk_reasons(finding) if finding else []

        results.append(
            {
                "id": item.id,
                "has_qr": True,
                "decoded_url": decoded_url,
                "is_suspicious": len(risk_reasons) > 0,
                "risk_reasons": risk_reasons,
                "destination_host": destination_host,
            }
        )

    return {"results": results}


class WatcherStartRequest(BaseModel):
    host: str = Field(default=DEFAULT_IMAP_HOST)
    email: str = Field(min_length=3)
    app_password: str = Field(min_length=1)
    poll_interval_sec: int = Field(default=DEFAULT_POLL_INTERVAL_SEC, ge=5, le=3600)


@app.get("/watcher/status")
def watcher_status() -> dict[str, Any]:
    """Return current IMAP watcher state without exposing credentials."""
    return inbox_watcher.get_status()


@app.post("/watcher/start")
def watcher_start(payload: WatcherStartRequest) -> dict[str, Any]:
    """Verify IMAP credentials immediately and start background polling."""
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
    """Stop background polling and clear the in-memory password."""
    return inbox_watcher.stop(clear_alerts=False)


@app.post("/watcher/poll")
def watcher_poll_now() -> dict[str, Any]:
    """Trigger an immediate IMAP poll cycle."""
    status = inbox_watcher.get_status()
    if status["status"] == "stopped":
        raise HTTPException(status_code=400, detail="Watcher is stopped. Start it before polling.")
    return inbox_watcher.poll_once()


@app.get("/watcher/alerts")
def watcher_alerts() -> list[dict[str, Any]]:
    """Return summaries of emails analyzed by the IMAP watcher."""
    return inbox_watcher.list_alerts()


@app.get("/watcher/alerts/{alert_id}")
def watcher_alert_detail(alert_id: str) -> dict[str, Any]:
    """Return the full forensic AnalysisResponse for a specific watcher alert."""
    alert = inbox_watcher.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Watcher alert '{alert_id}' not found.")
    return alert
