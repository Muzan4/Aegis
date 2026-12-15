"""URL extraction, brand lookalike/homoglyph detection, and safe HEAD-only redirect tracer."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup
from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein

# Curated list of 50 major global & Indian brands / portals
BRAND_DOMAINS: list[tuple[str, str]] = [
    ("PayPal", "paypal.com"),
    ("Google", "google.com"),
    ("Microsoft", "microsoft.com"),
    ("Amazon", "amazon.com"),
    ("Apple", "apple.com"),
    ("Netflix", "netflix.com"),
    ("Meta", "facebook.com"),
    ("Instagram", "instagram.com"),
    ("LinkedIn", "linkedin.com"),
    ("Dropbox", "dropbox.com"),
    ("Adobe", "adobe.com"),
    ("DocuSign", "docusign.com"),
    ("Stripe", "stripe.com"),
    ("FedEx", "fedex.com"),
    ("DHL", "dhl.com"),
    ("UPS", "ups.com"),
    ("Chase", "chase.com"),
    ("Bank of America", "bankofamerica.com"),
    ("Wells Fargo", "wellsfargo.com"),
    ("Citibank", "citibank.com"),
    ("HSBC", "hsbc.com"),
    ("Barclays", "barclays.co.uk"),
    ("American Express", "americanexpress.com"),
    ("Coinbase", "coinbase.com"),
    ("Binance", "binance.com"),
    ("GitHub", "github.com"),
    ("Slack", "slack.com"),
    ("Zoom", "zoom.us"),
    ("Salesforce", "salesforce.com"),
    ("Shopify", "shopify.com"),
    # Indian banks & portals
    ("SBI", "onlinesbi.sbi"),
    ("HDFC Bank", "hdfcbank.com"),
    ("ICICI Bank", "icicibank.com"),
    ("Axis Bank", "axisbank.com"),
    ("Kotak Mahindra", "kotak.com"),
    ("Yes Bank", "yesbank.in"),
    ("PNB", "pnbindia.in"),
    ("NPCI", "npci.org.in"),
    ("UIDAI Aadhaar", "uidai.gov.in"),
    ("Income Tax India", "incometax.gov.in"),
    ("IRCTC", "irctc.co.in"),
    ("DigiLocker", "digilocker.gov.in"),
    ("Paytm", "paytm.com"),
    ("PhonePe", "phonepe.com"),
    ("Razorpay", "razorpay.com"),
    ("Zerodha", "zerodha.com"),
    ("EPFO", "epfindia.gov.in"),
    ("Parivahan", "parivahan.gov.in"),
    ("Flipkart", "flipkart.com"),
    ("Amazon India", "amazon.in"),
]

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)


def _extract_host(url: str) -> str:
    try:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        return (parsed.hostname or "").lower().strip(".")
    except Exception:
        return ""


def _detect_homoglyphs(host: str) -> tuple[bool, bool, list[int]]:
    """Detect Punycode (xn--) and non-ASCII homoglyph character indices."""
    is_punycode = "xn--" in host
    homoglyph_indices: list[int] = []
    for idx, ch in enumerate(host):
        if ord(ch) > 127:
            homoglyph_indices.append(idx)
    return is_punycode, len(homoglyph_indices) > 0, homoglyph_indices


def _compute_brand_lookalike(host: str) -> dict[str, Any] | None:
    """Compare domain against 50 major brands using rapidfuzz Levenshtein distance."""
    if not host:
        return None

    # Strip common demo/sub-label suffixes for base comparison as well
    labels = host.split(".")
    candidate_sld = labels[-2] if len(labels) >= 2 else host
    # Also check full host if it's a hyphenated demo like paypa1-demo.example
    best_match: dict[str, Any] | None = None
    best_score = 0.0

    for brand_name, brand_domain in BRAND_DOMAINS:
        if host == brand_domain or host.endswith("." + brand_domain):
            return None  # Exact legitimate brand domain

        brand_sld = brand_domain.split(".")[0]

        # Compare both full domain and SLD/prefix
        sim_full = fuzz.ratio(host, brand_domain) / 100.0
        sim_sld = fuzz.ratio(candidate_sld, brand_sld) / 100.0
        # Handle prefix spoofing like paypa1-demo vs paypal
        prefix_part = candidate_sld.split("-")[0] if "-" in candidate_sld else candidate_sld
        sim_prefix = fuzz.ratio(prefix_part, brand_sld) / 100.0

        score = max(sim_full, sim_sld, sim_prefix)
        if score >= 0.72 and score > best_score:
            # Compute character-level diff indices on host against brand_domain
            target_str = brand_domain if sim_full >= max(sim_sld, sim_prefix) else brand_sld
            source_str = host if sim_full >= max(sim_sld, sim_prefix) else prefix_part
            opcodes = Levenshtein.opcodes(source_str, target_str)
            diff_indices: list[int] = []
            for tag, i1, i2, _j1, _j2 in opcodes:
                if tag in ("replace", "insert"):
                    diff_indices.extend(range(i1, i2))
            if not diff_indices and source_str != target_str:
                diff_indices = list(range(len(source_str)))

            best_score = score
            best_match = {
                "brand": brand_name,
                "brand_domain": brand_domain,
                "similarity": round(score, 3),
                "diff_indices": sorted(set(diff_indices)),
            }

    return best_match


def _is_safe_public_url(url: str) -> bool:
    """Guard against SSRF: only allow http/https to non-private, non-loopback hosts."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if host in ("localhost", "127.0.0.1", "::1") or host.endswith((".local", ".internal", ".example")):
            return False
        ip_str = socket.gethostbyname(host)
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except Exception:
        return False


def trace_redirects_head(url: str, max_hops: int = 5) -> list[dict[str, Any]]:
    """Opt-in, HEAD-only redirect tracer strictly for benign demo URLs."""
    if not _is_safe_public_url(url):
        return [{"url": url, "status": "blocked_or_demo_only"}]

    chain: list[dict[str, Any]] = []
    current = url
    try:
        with httpx.Client(follow_redirects=False, timeout=3.0) as client:
            for _ in range(max_hops):
                if not _is_safe_public_url(current):
                    chain.append({"url": current, "status": "blocked"})
                    break
                resp = client.head(current)
                chain.append({"url": current, "status": resp.status_code})
                if resp.is_redirect and "location" in resp.headers:
                    current = str(resp.headers["location"])
                else:
                    break
    except Exception as exc:
        chain.append({"url": current, "status": f"error: {type(exc).__name__}"})
    return chain


def analyze_urls(
    plain_text: str,
    raw_html: str,
    qr_urls: list[str] | None = None,
    trace_redirects: bool = False,
) -> list[dict[str, Any]]:
    """Extract and analyze all URLs from HTML, plain text, and decoded QR codes."""
    discovered: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    if raw_html:
        soup = BeautifulSoup(raw_html, "lxml")
        for tag in soup.find_all(["a", "area", "form"]):
            href = (tag.get("href") or tag.get("action") or "").strip()
            if not href or href.startswith(("#", "mailto:", "tel:")):
                continue
            display = " ".join(tag.get_text(" ", strip=True).split())
            key = (href, display, "html")
            if key not in seen_pairs:
                seen_pairs.add(key)
                discovered.append({"url": href, "display_text": display, "source": "html"})

    if plain_text:
        for m in URL_REGEX.finditer(plain_text):
            u = m.group(0).rstrip(".,;:")
            key = (u, u, "text")
            if not any(d["url"] == u for d in discovered) and key not in seen_pairs:
                seen_pairs.add(key)
                discovered.append({"url": u, "display_text": u, "source": "text"})

    for q_url in qr_urls or []:
        u = q_url.strip()
        if u:
            discovered.append({"url": u, "display_text": "[QR Code Image]", "source": "qr_code"})

    results: list[dict[str, Any]] = []
    for item in discovered:
        url = item["url"]
        display = item["display_text"]
        source = item["source"]
        host = _extract_host(url)

        # Check display-vs-href mismatch if display text contains a URL or domain-like string
        display_mismatch = False
        if source == "html" and display:
            disp_urls = URL_REGEX.findall(display)
            if disp_urls:
                disp_host = _extract_host(disp_urls[0])
                if disp_host and host and disp_host != host:
                    display_mismatch = True
            else:
                # Check if display text looks like a bare domain e.g. "paypal.com"
                dom_m = re.search(r"\b([a-z0-9-]+\.[a-z]{2,})\b", display.lower())
                if dom_m and host and dom_m.group(1) != host and not host.endswith("." + dom_m.group(1)):
                    display_mismatch = True

        is_punycode, has_homoglyphs, homoglyph_indices = _detect_homoglyphs(host)
        lookalike = _compute_brand_lookalike(host)

        highlight_indices = sorted(
            set(homoglyph_indices + (lookalike["diff_indices"] if lookalike else []))
        )

        redirect_chain = trace_redirects_head(url) if trace_redirects else []

        results.append(
            {
                "url": url,
                "host": host,
                "display_text": display,
                "source": source,
                "display_mismatch": display_mismatch,
                "is_punycode": is_punycode,
                "has_homoglyphs": has_homoglyphs,
                "highlight_indices": highlight_indices,
                "lookalike_match": lookalike,
                "redirect_chain": redirect_chain,
            }
        )

    return results
