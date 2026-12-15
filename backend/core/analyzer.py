"""End-to-end Aegis forensic analysis pipeline."""

from __future__ import annotations

from typing import Any

from backend.core.decloak import analyze_decloak
from backend.core.headers import analyze_headers
from backend.core.nlp import analyze_nlp
from backend.core.parser import parse_email
from backend.core.scorer import score_findings
from backend.core.urls import analyze_urls


def run_analysis(raw_input: bytes | str, trace_redirects: bool = False) -> dict[str, Any]:
    """Execute the full forensic pipeline on raw .eml bytes or pasted email text."""
    parsed = parse_email(raw_input)
    header_res = analyze_headers(parsed["headers"])
    decloak_res = analyze_decloak(
        plain_text=parsed["plain_text"],
        raw_html=parsed["raw_html"],
        attachments=parsed["attachments"],
    )
    url_res = analyze_urls(
        plain_text=decloak_res["decloaked_text"],
        raw_html=parsed["raw_html"],
        qr_urls=decloak_res["qr_urls"],
        trace_redirects=trace_redirects,
    )
    nlp_res = analyze_nlp(
        decloaked_text=decloak_res["decloaked_text"],
        subject=parsed["headers"].get("subject", ""),
    )
    score_res = score_findings(header_res, url_res, decloak_res, nlp_res)

    # Strip raw binary bytes from attachments before returning JSON
    safe_attachments = [
        {
            "filename": att["filename"],
            "content_type": att["content_type"],
            "size": att["size"],
            "sha256": att["sha256"],
            "content_id": att["content_id"],
            "is_inline": att["is_inline"],
        }
        for att in parsed["attachments"]
    ]

    return {
        "sha256": parsed["sha256"],
        "analyzed_at": parsed["analyzed_at"],
        "size_bytes": parsed["size_bytes"],
        "summary": {
            "score": score_res["score"],
            "risk_band": score_res["risk_band"],
            "next_step": score_res["next_step"],
            "category_breakdown": score_res["category_breakdown"],
        },
        "rules": score_res["rules"],
        "headers": {
            "subject": parsed["headers"]["subject"],
            "from": parsed["headers"]["from"],
            "to": parsed["headers"]["to"],
            "date": parsed["headers"]["date"],
            "reply_to": parsed["headers"]["reply_to"],
            "return_path": parsed["headers"]["return_path"],
            "message_id": parsed["headers"]["message_id"],
            "all": parsed["headers"]["all"],
            "forensics": header_res,
        },
        "urls": url_res,
        "decloak": decloak_res,
        "nlp": nlp_res,
        "body": {
            "plain_text": parsed["plain_text"],
            "decloaked_text": decloak_res["decloaked_text"],
            "raw_html": parsed["raw_html"],
        },
        "attachments": safe_attachments,
    }
