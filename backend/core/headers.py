"""Email header forensics: domain mismatches, auth alignment, and SMTP hop timeline."""

from __future__ import annotations

import email.utils
import re
from datetime import datetime, timezone
from typing import Any


def _extract_domain(header_val: str) -> tuple[str, str]:
    """Return (email_address, domain) from a header string."""
    if not header_val:
        return "", ""
    _, addr = email.utils.parseaddr(header_val)
    addr = addr.strip().lower()
    if "@" in addr:
        return addr, addr.split("@", 1)[1].strip(">")
    return addr, ""


_MULTI_PART_TLDS = frozenset(
    {"co.uk", "co.in", "org.in", "gov.in", "ac.in", "net.in", "com.au", "co.jp"}
)


def _registered_domain(domain: str) -> str:
    clean = domain.lower().strip(".")
    parts = clean.split(".")
    if len(parts) <= 2:
        return clean
    if ".".join(parts[-2:]) in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _domains_match(d1: str, d2: str) -> bool:
    """Check if two domains are identical or share the same organizational base."""
    if not d1 or not d2:
        return True
    d1, d2 = d1.lower().strip("."), d2.lower().strip(".")
    if d1 == d2:
        return True
    # Subdomain / sibling-subdomain alignment (e.g. classroom.google.com vs bounces.google.com)
    if d1.endswith("." + d2) or d2.endswith("." + d1):
        return True
    return _registered_domain(d1) == _registered_domain(d2)


def _parse_auth_results(auth_headers: list[str], from_domain: str) -> dict[str, Any]:
    """Parse SPF, DKIM, and DMARC status and domain alignment from Authentication-Results."""
    combined = " ; ".join(auth_headers)
    lower = combined.lower()

    def _find_status(mech: str) -> str:
        m = re.search(rf"\b{mech}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", lower)
        return m.group(1) if m else "none"

    spf_status = _find_status("spf")
    dkim_status = _find_status("dkim")
    dmarc_status = _find_status("dmarc")

    # Extract domain hints for alignment
    spf_domain_m = re.search(r"smtp\.mailfrom\s*=\s*([^\s;]+)", lower)
    spf_domain = spf_domain_m.group(1).split("@")[-1].strip(">") if spf_domain_m else ""

    dkim_domain_m = re.search(r"header\.d\s*=\s*([^\s;]+)", lower)
    dkim_domain = dkim_domain_m.group(1).strip(">") if dkim_domain_m else ""

    dmarc_domain_m = re.search(r"header\.from\s*=\s*([^\s;]+)", lower)
    dmarc_domain = dmarc_domain_m.group(1).split("@")[-1].strip(">") if dmarc_domain_m else ""

    spf_aligned = _domains_match(from_domain, spf_domain) if spf_domain and from_domain else (spf_status == "pass")
    dkim_aligned = _domains_match(from_domain, dkim_domain) if dkim_domain and from_domain else (dkim_status == "pass")
    dmarc_aligned = _domains_match(from_domain, dmarc_domain) if dmarc_domain and from_domain else (dmarc_status == "pass")

    return {
        "spf": {"status": spf_status, "domain": spf_domain, "aligned": spf_aligned},
        "dkim": {"status": dkim_status, "domain": dkim_domain, "aligned": dkim_aligned},
        "dmarc": {"status": dmarc_status, "domain": dmarc_domain, "aligned": dmarc_aligned},
        "raw": combined,
    }


def _parse_received_hops(received_list: list[str]) -> list[dict[str, Any]]:
    """Parse Received headers chronologically (origin -> destination) with time deltas."""
    if not received_list:
        return []

    # Received headers are prepended by each hop, so reverse for chronological order
    chronological = list(reversed(received_list))
    hops: list[dict[str, Any]] = []
    prev_dt: datetime | None = None

    for idx, raw in enumerate(chronological, start=1):
        flat = " ".join(raw.split())

        from_m = re.search(r"\bfrom\s+([^\s(]+)", flat, re.IGNORECASE)
        by_m = re.search(r"\bby\s+([^\s(;]+)", flat, re.IGNORECASE)
        with_m = re.search(r"\bwith\s+([^\s;]+)", flat, re.IGNORECASE)

        from_host = from_m.group(1) if from_m else "unknown"
        by_host = by_m.group(1) if by_m else "unknown"
        protocol = with_m.group(1) if with_m else "SMTP"

        # Timestamp usually follows the last semicolon
        dt_obj: datetime | None = None
        if ";" in flat:
            date_part = flat.rsplit(";", 1)[-1].strip()
            try:
                dt_obj = email.utils.parsedate_to_datetime(date_part)
                if dt_obj.tzinfo is None:
                    dt_obj = dt_obj.replace(tzinfo=timezone.utc)
                else:
                    dt_obj = dt_obj.astimezone(timezone.utc)
            except Exception:
                dt_obj = None

        delay_seconds: float | None = None
        if dt_obj and prev_dt:
            delay_seconds = round((dt_obj - prev_dt).total_seconds(), 2)
        if dt_obj:
            prev_dt = dt_obj

        hops.append(
            {
                "hop_index": idx,
                "from_host": from_host,
                "by_host": by_host,
                "with_protocol": protocol,
                "timestamp": dt_obj.isoformat() if dt_obj else None,
                "delay_seconds": delay_seconds,
                "raw": flat,
            }
        )

    return hops


def analyze_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """Run full header forensic analysis."""
    from_addr, from_domain = _extract_domain(headers.get("from", ""))
    reply_addr, reply_domain = _extract_domain(headers.get("reply_to", ""))
    return_addr, return_domain = _extract_domain(headers.get("return_path", ""))

    reply_to_mismatch = bool(reply_domain and from_domain and not _domains_match(from_domain, reply_domain))
    return_path_mismatch = bool(return_domain and from_domain and not _domains_match(from_domain, return_domain))

    auth = _parse_auth_results(headers.get("authentication_results", []), from_domain)
    hops = _parse_received_hops(headers.get("received", []))

    return {
        "from_address": from_addr,
        "from_domain": from_domain,
        "reply_to_address": reply_addr,
        "reply_to_domain": reply_domain,
        "return_path_address": return_addr,
        "return_path_domain": return_domain,
        "reply_to_mismatch": reply_to_mismatch,
        "return_path_mismatch": return_path_mismatch,
        "authentication": auth,
        "hops": hops,
    }
