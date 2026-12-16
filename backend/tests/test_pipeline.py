"""Pytest suite verifying Aegis forensic pipeline across all 5 synthetic samples."""

from __future__ import annotations

from pathlib import Path

from backend.core.analyzer import run_analysis
from backend.core.scorer import score_findings
from backend.core.urls import analyze_urls, trace_redirects_head, validate_public_target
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


def test_ssrf_guard_blocks_loopback_and_metadata_without_network(monkeypatch) -> None:
    import httpx

    def _fail_if_network_called(*args, **kwargs):  # pragma: no cover
        raise AssertionError("Network client must not be invoked for blocked SSRF targets")

    monkeypatch.setattr(httpx, "Client", _fail_if_network_called)

    assert validate_public_target("http://127.0.0.1:8000") is False
    assert validate_public_target("http://169.254.169.254/latest/meta-data/") is False
    assert validate_public_target("file:///etc/passwd") is False

    res_loopback = trace_redirects_head("http://127.0.0.1:8000")
    res_metadata = trace_redirects_head("http://169.254.169.254/latest/meta-data/")
    assert res_loopback[0]["status"] == "blocked_or_demo_only"
    assert res_metadata[0]["status"] == "blocked_or_demo_only"


def test_structural_url_evasion_checks_and_plain_english_rules() -> None:
    html = """
    <html><body>
      <a href="https://bank.com@evil.example/login">Verify Bank</a>
      <a href="https://paypal.com.verify-login.example/signin">PayPal Login</a>
      <a href="https://tracker.example/go?redirect=https%3A%2F%2Fpaypa1-demo.example%2Fauth">Continue</a>
      <a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">Open Invoice</a>
      <a href="http://45.33.32.156:8443/panel">Portal</a>
      <a href="https://abc.trycloudflare.com/reset">Reset</a>
    </body></html>
    """
    urls = analyze_urls("", html, trace_redirects=False)

    by_url = {u["url"]: u for u in urls}
    assert by_url["https://bank.com@evil.example/login"]["userinfo_spoof"] is True
    assert by_url["https://bank.com@evil.example/login"]["host"] == "evil.example"

    sub_stuff = by_url["https://paypal.com.verify-login.example/signin"]["subdomain_brand_stuffing"]
    assert sub_stuff is not None
    assert sub_stuff["brand"] == "PayPal"
    assert sub_stuff["registered_domain"] == "verify-login.example"

    unwrapped = by_url["https://tracker.example/go?redirect=https%3A%2F%2Fpaypa1-demo.example%2Fauth"]["unwrapped_urls"]
    assert len(unwrapped) == 1
    assert unwrapped[0]["host"] == "paypa1-demo.example"
    assert unwrapped[0]["lookalike_match"]["brand"] == "PayPal"

    assert by_url["data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="]["dangerous_scheme"] == "data"
    assert by_url["http://45.33.32.156:8443/panel"]["is_ip_host"] is True
    assert by_url["http://45.33.32.156:8443/panel"]["non_standard_port"] == 8443
    assert by_url["https://abc.trycloudflare.com/reset"]["is_tunnel_host"] is True

    scored = score_findings(
        {"authentication": {}},
        urls,
        {"zero_width_count": 0, "hidden_css_snippets": [], "tracking_pixels": [], "suspicious_tags": []},
        {"phishing_probability": 0.0, "spans": [], "tactic_counts": {}},
    )
    assert scored["score"] >= 66
    explanations = " ".join(r["simple_explanation"] for r in scored["rules"])
    assert "'@' trick" in explanations
    assert "redirect parameter" in explanations
    assert "data:" in explanations
    assert "numeric IP address" in explanations
    assert "ephemeral tunnel/free-host domain" in explanations


def test_legitimate_google_classroom_no_false_positives() -> None:
    from backend.core.headers import analyze_headers

    headers = analyze_headers(
        {
            "from": '"Priyanka Vaddepalli (Classroom)" <no-reply@classroom.google.com>',
            "reply_to": "",
            "return_path": "<3123@chime-notifications-apps.bounces.google.com>",
            "authentication_results": [
                "mx.google.com; dkim=pass header.i=@classroom.google.com; spf=pass smtp.mailfrom=chime-notifications-apps.bounces.google.com; dmarc=pass (p=REJECT) header.from=google.com"
            ],
            "received": [],
        }
    )
    assert headers["return_path_mismatch"] is False

    urls = analyze_urls(
        plain_text="",
        raw_html='<a href="https://notifications.googleapis.com/email/redirect?t=abc">See details</a>',
        qr_urls=[],
        trace_redirects=False,
    )
    assert len(urls) == 1
    assert urls[0]["lookalike_match"] is None

    scored = score_findings(
        headers,
        urls,
        {"zero_width_count": 0, "hidden_css_snippets": [], "tracking_pixels": [{"src": "https://notifications.googleapis.com/a.gif", "alt": ""}], "suspicious_tags": []},
        {"phishing_probability": 0.55, "spans": [], "tactic_counts": {"Urgency": 0, "Authority": 0, "Credential/Payment": 0, "Isolation": 0}},
    )
    assert scored["risk_band"] == "Low"
    assert scored["score"] <= 10
    assert not any(r["category"] == "NLP & Manipulation" for r in scored["rules"])
    assert not any(r["category"] == "URL & Brand Spoofing" for r in scored["rules"])
    assert not any(r["category"] == "Headers & Auth" for r in scored["rules"])


def test_verified_marketing_ad_low_risk() -> None:
    from backend.core.headers import analyze_headers

    headers = analyze_headers(
        {
            "from": "Swiggy Instamart <noreply@swiggy.in>",
            "reply_to": "",
            "return_path": "<bounce@swiggy.in>",
            "authentication_results": [
                "mx.google.com; dkim=pass header.i=@swiggy.in; spf=pass smtp.mailfrom=swiggy.in; dmarc=pass header.from=swiggy.in"
            ],
            "received": [],
        }
    )
    scored = score_findings(
        headers,
        [],
        {
            "zero_width_count": 218,
            "zero_width_types": ["U+200C"],
            "hidden_css_snippets": [{"technique": "display:none", "text": "Warm picks for chilly days!"}],
            "tracking_pixels": [{"src": "https://moe_944p.api-03.moengage.com/pixel.gif", "alt": ""}],
            "suspicious_tags": [],
        },
        {"phishing_probability": 1.0, "spans": [], "tactic_counts": {"Urgency": 0, "Authority": 0, "Credential/Payment": 0, "Isolation": 0}},
    )
    assert scored["risk_band"] == "Low"
    assert scored["score"] <= 22
    assert not any(r["category"] == "NLP & Manipulation" for r in scored["rules"])


def test_benign_marketing_css_and_zwnj_spacers_ignored() -> None:
    from backend.core.decloak import analyze_decloak

    html = (
        '<div style="display:none;max-height:0px;overflow:hidden;mso-hide:all">Warm picks for chilly days!</div>'
        '<div style="display:none;max-height:0px;overflow:hidden">'
        + ("&#8204;&nbsp;" * 80)
        + "</div>"
        '<table><tr><td bgcolor="#FC8019"><span style="color:#ffffff">Order Now</span></td></tr></table>'
    )
    res = analyze_decloak(plain_text="", raw_html=html, attachments=[])
    assert res["zero_width_count"] == 0
    assert res["hidden_css_snippets"] == []


def test_scan_images_qr_endpoint() -> None:
    import base64
    import io
    import qrcode
    from PIL import Image
    from fastapi.testclient import TestClient

    from backend.main import app

    qr_url = "https://paypa1-demo.example/verify"
    qr_img = qrcode.make(qr_url).convert("RGB")
    qr_buf = io.BytesIO()
    qr_img.save(qr_buf, format="PNG")
    qr_b64 = base64.b64encode(qr_buf.getvalue()).decode("ascii")

    blank_img = Image.new("RGB", (100, 100), (240, 240, 240))
    blank_buf = io.BytesIO()
    blank_img.save(blank_buf, format="PNG")
    blank_b64 = base64.b64encode(blank_buf.getvalue()).decode("ascii")

    client = TestClient(app)
    resp = client.post(
        "/scan-images-qr",
        json={
            "images": [
                {"id": "img-qr", "data_b64": f"data:image/png;base64,{qr_b64}"},
                {"id": "img-clean", "data_b64": blank_b64},
            ]
        },
    )
    assert resp.status_code == 200
    results = resp.json()["results"]
    assert len(results) == 2

    qr_res = results[0]
    assert qr_res["id"] == "img-qr"
    assert qr_res["has_qr"] is True
    assert qr_res["decoded_url"] == qr_url
    assert qr_res["is_suspicious"] is True
    assert qr_res["destination_host"] == "paypa1-demo.example"
    assert len(qr_res["risk_reasons"]) >= 1

    clean_res = results[1]
    assert clean_res["id"] == "img-clean"
    assert clean_res["has_qr"] is False
    assert clean_res["decoded_url"] is None
    assert clean_res["is_suspicious"] is False
