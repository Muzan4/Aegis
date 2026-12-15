"""Pytest suite verifying Aegis forensic pipeline across all 5 synthetic samples."""

from __future__ import annotations

from pathlib import Path

from backend.core.analyzer import run_analysis
from backend.generate_samples import SAMPLES_DIR, generate_all


def _ensure_samples() -> None:
    if not (SAMPLES_DIR / "01_clean_newsletter.eml").exists():
        generate_all()


def _analyze_sample(filename: str) -> dict:
    _ensure_samples()
    raw = (SAMPLES_DIR / filename).read_bytes()
    return run_analysis(raw, trace_redirects=False)


def test_01_clean_newsletter_low_risk() -> None:
    res = _analyze_sample("01_clean_newsletter.eml")
    assert res["summary"]["risk_band"] == "Low"
    assert res["summary"]["score"] <= 30
    assert res["headers"]["forensics"]["authentication"]["spf"]["status"] == "pass"
    assert res["headers"]["forensics"]["authentication"]["dkim"]["status"] == "pass"
    assert res["headers"]["forensics"]["authentication"]["dmarc"]["status"] == "pass"
    assert len(res["headers"]["forensics"]["hops"]) == 2
    assert res["headers"]["forensics"]["hops"][1]["delay_seconds"] == 3.0


def test_02_spoofed_bank_alert() -> None:
    res = _analyze_sample("02_spoofed_bank_alert.eml")
    assert res["summary"]["risk_band"] == "High"
    assert res["summary"]["score"] >= 66
    forensics = res["headers"]["forensics"]
    assert forensics["authentication"]["spf"]["status"] == "fail"
    assert forensics["authentication"]["dmarc"]["status"] == "fail"
    assert forensics["reply_to_mismatch"] is True
    assert forensics["return_path_mismatch"] is True
    assert any(u["display_mismatch"] for u in res["urls"])
    assert any(u["lookalike_match"] and u["lookalike_match"]["brand"] == "HDFC Bank" for u in res["urls"])


def test_03_quishing_invoice() -> None:
    res = _analyze_sample("03_quishing_invoice.eml")
    assert res["summary"]["risk_band"] in ("Medium", "High")
    assert res["summary"]["score"] >= 50
    qr_urls = [u for u in res["urls"] if u["source"] == "qr_code"]
    assert len(qr_urls) == 1
    assert "paypa1-demo.example" in qr_urls[0]["url"]
    assert qr_urls[0]["lookalike_match"] is not None
    assert qr_urls[0]["lookalike_match"]["brand"] == "PayPal"
    assert len(qr_urls[0]["highlight_indices"]) > 0


def test_04_cloaked_tracking() -> None:
    res = _analyze_sample("04_cloaked_tracking.eml")
    decloak = res["decloak"]
    assert decloak["zero_width_count"] >= 3
    assert "\u200b" not in decloak["decloaked_text"]
    assert "\u200c" not in decloak["decloaked_text"]
    assert "\ufeff" not in decloak["decloaked_text"]
    techniques = {h["technique"] for h in decloak["hidden_css_snippets"]}
    assert "display:none" in techniques
    assert "opacity:0" in techniques or "font-size:0" in techniques
    assert "white-on-white" in techniques
    assert len(decloak["tracking_pixels"]) == 1
    assert res["summary"]["score"] >= 31


def test_05_clean_header_bec() -> None:
    res = _analyze_sample("05_clean_header_bec.eml")
    forensics = res["headers"]["forensics"]
    assert forensics["authentication"]["spf"]["status"] == "pass"
    assert forensics["authentication"]["dkim"]["status"] == "pass"
    assert forensics["authentication"]["dmarc"]["status"] == "pass"
    assert len(res["urls"]) == 0
    tactics = {s["tactic"] for s in res["nlp"]["spans"]}
    assert "Authority" in tactics
    assert "Credential/Payment" in tactics
    assert "Isolation" in tactics
    assert res["summary"]["risk_band"] in ("Medium", "High")
    assert res["summary"]["score"] >= 50
