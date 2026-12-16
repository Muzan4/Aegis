"""URL extraction, brand lookalike/homoglyph detection, structural evasion checks, and SSRF-hardened HEAD-only redirect tracer."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup
from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein

try:
    import tldextract as _tldextract

    _EXTRACTOR = _tldextract.TLDExtract(suffix_list_urls=())
except ImportError:  # pragma: no cover - fallback when tldextract is not installed
    _EXTRACTOR = None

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

REDIRECT_PARAM_NAMES = frozenset(
    {"url", "next", "redirect", "redirect_uri", "dest", "target", "u", "goto", "continue"}
)
DANGEROUS_SCHEMES = frozenset({"data", "javascript", "file"})
SHORTENER_HOSTS = frozenset({"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly"})
TUNNEL_SUFFIXES = (
    "ngrok-free.app",
    "ngrok.io",
    "trycloudflare.com",
    "workers.dev",
    "pages.dev",
)
MULTI_PART_TLDS = frozenset(
    {"co.uk", "co.in", "org.in", "gov.in", "ac.in", "net.in", "com.au", "co.jp"}
)

# Official sibling/API/CDN domains owned by the protected brands above (prevents false-positive lookalike hits)
OFFICIAL_BRAND_DOMAINS = frozenset(
    {
        "googleapis.com",
        "googleusercontent.com",
        "gstatic.com",
        "google.co.in",
        "google.co.uk",
        "gmail.com",
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "microsoftonline.com",
        "office.com",
        "office365.com",
        "live.com",
        "outlook.com",
        "sharepoint.com",
        "azure.com",
        "icloud.com",
        "mzstatic.com",
        "amazonaws.com",
        "cloudfront.net",
        "paypalobjects.com",
        "githubusercontent.com",
        "github.io",
        "fbcdn.net",
        "licdn.com",
        "slack-edge.com",
        "zoomgov.com",
        "stripe.network",
        "hdfcbank.net",
        "icicibank.co.in",
    }
)


def _is_official_brand_host(host: str) -> bool:
    clean = host.lower().strip(".")
    if not clean:
        return False
    for official in OFFICIAL_BRAND_DOMAINS:
        if clean == official or clean.endswith("." + official):
            return True
    for _brand_name, brand_domain in BRAND_DOMAINS:
        if clean == brand_domain or clean.endswith("." + brand_domain):
            return True
    return False


def _extract_host(url: str) -> str:
    try:
        parsed = urlsplit(url if "://" in url else f"http://{url}")
        return (parsed.hostname or "").lower().strip(".")
    except Exception:
        return ""


def _split_domain(host: str) -> tuple[str, str]:
    """Return (subdomain, registered_domain) using tldextract offline or a multi-TLD fallback."""
    clean = host.lower().strip(".")
    if not clean:
        return "", ""
    try:
        ipaddress.ip_address(clean)
        return "", clean
    except ValueError:
        pass

    if _EXTRACTOR is not None:
        ext = _EXTRACTOR(clean)
        reg = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else (ext.domain or clean)
        return ext.subdomain, reg

    parts = clean.split(".")
    if len(parts) <= 2:
        return "", clean
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        reg = ".".join(parts[-3:])
        sub = ".".join(parts[:-3])
        return sub, reg
    return ".".join(parts[:-2]), ".".join(parts[-2:])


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
    if not host or _is_official_brand_host(host):
        return None

    labels = host.split(".")
    candidate_sld = labels[-2] if len(labels) >= 2 else host
    best_match: dict[str, Any] | None = None
    best_score = 0.0

    for brand_name, brand_domain in BRAND_DOMAINS:
        if host == brand_domain or host.endswith("." + brand_domain):
            return None  # Exact legitimate brand domain

        brand_sld = brand_domain.split(".")[0]

        sim_full = fuzz.ratio(host, brand_domain) / 100.0
        sim_sld = fuzz.ratio(candidate_sld, brand_sld) / 100.0
        prefix_part = candidate_sld.split("-")[0] if "-" in candidate_sld else candidate_sld
        sim_prefix = fuzz.ratio(prefix_part, brand_sld) / 100.0

        score = max(sim_full, sim_sld, sim_prefix)
        if score >= 0.72 and score > best_score:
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


def _detect_subdomain_brand_stuffing(host: str) -> dict[str, str] | None:
    """Flag when a protected brand appears in the subdomain of an unrelated registered domain."""
    if not host or _is_official_brand_host(host):
        return None
    subdomain, registered_domain = _split_domain(host)
    if not subdomain or not registered_domain:
        return None

    for brand_name, brand_domain in BRAND_DOMAINS:
        if registered_domain == brand_domain or registered_domain.endswith("." + brand_domain):
            return None

        brand_sld = brand_domain.split(".")[0].lower()
        if len(brand_sld) < 3:
            continue
        sub_tokens = set(re.split(r"[.\-_]", subdomain.lower()))
        if brand_domain in subdomain.lower() or brand_sld in sub_tokens:
            return {
                "brand": brand_name,
                "brand_domain": brand_domain,
                "subdomain": subdomain,
                "registered_domain": registered_domain,
            }
    return None


def _is_ip_address(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _detect_userinfo_spoof(url: str) -> tuple[bool, str]:
    """Detect userinfo '@' authority spoofing in netloc (e.g. https://bank.com@evil.example)."""
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False, ""
        if parsed.username is not None or "@" in parsed.netloc:
            prefix = parsed.netloc.split("@", 1)[0]
            return True, prefix
    except Exception:
        pass
    return False, ""


def _unwrap_redirect_targets(url: str) -> list[dict[str, Any]]:
    """Statically unwrap nested redirect query parameters and analyze embedded HTTP(S) URLs."""
    unwrapped: list[dict[str, Any]] = []
    try:
        parsed = urlsplit(url)
        if not parsed.query:
            return unwrapped
        params = parse_qs(parsed.query, keep_blank_values=False)
        for key, values in params.items():
            if key.lower() not in REDIRECT_PARAM_NAMES:
                continue
            for raw_val in values:
                decoded = raw_val
                for _ in range(3):
                    next_decoded = unquote(decoded)
                    if next_decoded == decoded:
                        break
                    decoded = next_decoded
                if decoded.lower().startswith(("http://", "https://")):
                    target_host = _extract_host(decoded)
                    is_puny, has_homo, _ = _detect_homoglyphs(target_host)
                    lookalike = _compute_brand_lookalike(target_host)
                    sub_stuff = _detect_subdomain_brand_stuffing(target_host)
                    userinfo_spoof, _ = _detect_userinfo_spoof(decoded)
                    unwrapped.append(
                        {
                            "param": key,
                            "url": decoded,
                            "host": target_host,
                            "lookalike_match": lookalike,
                            "subdomain_brand_stuffing": sub_stuff,
                            "is_punycode": is_puny,
                            "has_homoglyphs": has_homo,
                            "userinfo_spoof": userinfo_spoof,
                        }
                    )
    except Exception:
        pass
    return unwrapped


def validate_public_target(url: str) -> bool:
    """Strict SSRF guard: allow only http/https where all resolved A/AAAA IPs are global."""
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            return False

        host = parsed.hostname.lower().strip(".")
        if (
            host in ("localhost", "127.0.0.1", "::1")
            or host.endswith((".local", ".internal", ".example", ".localhost", ".test", ".invalid"))
        ):
            return False

        port = parsed.port or (443 if scheme == "https" else 80)

        # If hostname is already a literal IP, validate directly before DNS lookup
        try:
            literal_ip = ipaddress.ip_address(host.strip("[]"))
            return literal_ip.is_global and not literal_ip.is_multicast
        except ValueError:
            pass

        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        if not infos:
            return False

        for _family, _type, _proto, _canonname, sockaddr in infos:
            ip_raw = str(sockaddr[0]).split("%", 1)[0]
            ip = ipaddress.ip_address(ip_raw)
            if not ip.is_global or ip.is_multicast:
                return False

        return True
    except Exception:
        return False


def _is_safe_public_url(url: str) -> bool:
    """Backwards-compatible alias for validate_public_target."""
    return validate_public_target(url)


def trace_redirects_head(url: str, max_hops: int = 5) -> list[dict[str, Any]]:
    """Opt-in, SSRF-hardened HEAD-only redirect tracer (manual hop-by-hop, 2.0s timeout)."""
    if not validate_public_target(url):
        return [{"url": url, "status": "blocked_or_demo_only"}]

    chain: list[dict[str, Any]] = []
    current = url
    try:
        with httpx.Client(follow_redirects=False, timeout=2.0) as client:
            for _ in range(max_hops):
                if not validate_public_target(current):
                    chain.append({"url": current, "status": "blocked"})
                    break
                resp = client.head(current)
                chain.append({"url": current, "status": resp.status_code})
                if resp.is_redirect and "location" in resp.headers:
                    next_url = urljoin(current, str(resp.headers["location"]))
                    if not validate_public_target(next_url):
                        chain.append({"url": next_url, "status": "blocked"})
                        break
                    current = next_url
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

        parsed = urlsplit(url if "://" in url or url.startswith(tuple(f"{s}:" for s in DANGEROUS_SCHEMES)) else f"http://{url}")
        scheme = parsed.scheme.lower()
        dangerous_scheme = scheme if scheme in DANGEROUS_SCHEMES else None

        host = "" if dangerous_scheme else _extract_host(url)
        userinfo_spoof, userinfo_prefix = (False, "") if dangerous_scheme else _detect_userinfo_spoof(url)

        # Check display-vs-href mismatch if display text contains a URL or domain-like string
        display_mismatch = False
        if source == "html" and display and not dangerous_scheme:
            disp_urls = URL_REGEX.findall(display)
            if disp_urls:
                disp_host = _extract_host(disp_urls[0])
                if disp_host and host and disp_host != host:
                    display_mismatch = True
            else:
                dom_m = re.search(r"\b([a-z0-9-]+\.[a-z]{2,})\b", display.lower())
                if dom_m and host and dom_m.group(1) != host and not host.endswith("." + dom_m.group(1)):
                    display_mismatch = True

        is_punycode, has_homoglyphs, homoglyph_indices = _detect_homoglyphs(host)
        lookalike = _compute_brand_lookalike(host)
        subdomain_brand_stuffing = _detect_subdomain_brand_stuffing(host)
        unwrapped_urls = [] if dangerous_scheme else _unwrap_redirect_targets(url)
        is_ip_host = _is_ip_address(host)

        try:
            port = parsed.port
        except ValueError:
            port = None
        non_standard_port = port if (port is not None and port not in (80, 443) and not dangerous_scheme) else None

        is_shortener = host in SHORTENER_HOSTS or any(host.endswith("." + s) for s in SHORTENER_HOSTS)
        is_tunnel_host = any(host == suf or host.endswith("." + suf) for suf in TUNNEL_SUFFIXES)

        highlight_indices = sorted(
            set(homoglyph_indices + (lookalike["diff_indices"] if lookalike else []))
        )

        redirect_chain = (
            trace_redirects_head(url) if (trace_redirects and not dangerous_scheme) else []
        )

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
                "userinfo_spoof": userinfo_spoof,
                "userinfo_prefix": userinfo_prefix,
                "subdomain_brand_stuffing": subdomain_brand_stuffing,
                "unwrapped_urls": unwrapped_urls,
                "is_ip_host": is_ip_host,
                "non_standard_port": non_standard_port,
                "dangerous_scheme": dangerous_scheme,
                "is_shortener": is_shortener,
                "is_tunnel_host": is_tunnel_host,
            }
        )

    return results
