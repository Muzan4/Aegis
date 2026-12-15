"""Weighted 0-100 risk engine with forensic + plain-English explanations."""

from __future__ import annotations

from typing import Any


def score_findings(
    header_res: dict[str, Any],
    url_res: list[dict[str, Any]],
    decloak_res: dict[str, Any],
    nlp_res: dict[str, Any],
) -> dict[str, Any]:
    """Aggregate findings into a 0-100 risk score, rules list, risk band, and next_step."""
    rules: list[dict[str, Any]] = []

    def add_rule(points: int, category: str, forensic_detail: str, simple_explanation: str) -> None:
        rules.append(
            {
                "points": points,
                "category": category,
                "forensic_detail": forensic_detail,
                "simple_explanation": simple_explanation,
            }
        )

    # 1. Header & Authentication Rules
    auth = header_res.get("authentication", {})
    spf = auth.get("spf", {})
    dkim = auth.get("dkim", {})
    dmarc = auth.get("dmarc", {})

    if spf.get("status") in ("fail", "softfail"):
        add_rule(
            18,
            "Headers & Auth",
            f"SPF verification {spf.get('status')} (smtp.mailfrom={spf.get('domain') or 'unknown'}).",
            "The sending server is not authorized to send emails on behalf of this domain.",
        )
    if dkim.get("status") == "fail":
        add_rule(
            15,
            "Headers & Auth",
            f"DKIM signature check failed (header.d={dkim.get('domain') or 'unknown'}).",
            "The email's digital signature failed verification, meaning it may have been altered or forged.",
        )
    if dmarc.get("status") == "fail":
        add_rule(
            18,
            "Headers & Auth",
            f"DMARC policy check failed for From domain '{header_res.get('from_domain')}'.",
            "This message failed domain anti-spoofing checks (DMARC) and is likely impersonating the sender.",
        )
    if header_res.get("reply_to_mismatch"):
        add_rule(
            15,
            "Headers & Auth",
            f"Reply-To domain '{header_res.get('reply_to_domain')}' differs from From domain '{header_res.get('from_domain')}'.",
            f"If you hit Reply, your response goes to a different address ({header_res.get('reply_to_address')}) than the sender shown.",
        )
    if header_res.get("return_path_mismatch"):
        add_rule(
            10,
            "Headers & Auth",
            f"Return-Path domain '{header_res.get('return_path_domain')}' differs from From domain '{header_res.get('from_domain')}'.",
            "The hidden bounce/return address belongs to a completely different domain than the visible sender.",
        )

    # 2. URL & Lookalike Rules
    lookalike_urls = [u for u in url_res if u.get("lookalike_match")]
    homoglyph_urls = [u for u in url_res if u.get("is_punycode") or u.get("has_homoglyphs")]
    mismatch_urls = [u for u in url_res if u.get("display_mismatch")]
    qr_urls = [u for u in url_res if u.get("source") == "qr_code"]

    if lookalike_urls:
        top = lookalike_urls[0]
        lm = top["lookalike_match"]
        add_rule(
            28,
            "URL & Brand Spoofing",
            f"Lookalike domain '{top['host']}' mimics '{lm['brand_domain']}' ({lm['brand']}, {int(lm['similarity'] * 100)}% match).",
            f"A link pretends to be {lm['brand']} ({lm['brand_domain']}) but actually goes to a lookalike address ({top['host']}).",
        )
    if homoglyph_urls:
        hosts = ", ".join(u["host"] for u in homoglyph_urls[:2])
        add_rule(
            22,
            "URL & Brand Spoofing",
            f"Punycode/Unicode homoglyph characters detected in host(s): {hosts}.",
            "A link uses disguised lookalike characters (homoglyphs) to trick your eyes into trusting a fake website.",
        )
    if mismatch_urls:
        add_rule(
            18,
            "URL & Brand Spoofing",
            f"Display text vs. href domain mismatch on {len(mismatch_urls)} link(s).",
            "The visible link text shows one website, but clicking it takes you to a different destination.",
        )
    if qr_urls:
        add_rule(
            20,
            "Quishing (QR Code)",
            f"Embedded QR code decodes to URL: {qr_urls[0]['url']}.",
            "This email hides a web link inside a QR code image to bypass normal email link scanners.",
        )

    # 3. De-Cloaking Rules
    zw_count = decloak_res.get("zero_width_count", 0)
    hidden_css = decloak_res.get("hidden_css_snippets", [])
    pixels = decloak_res.get("tracking_pixels", [])
    susp_tags = decloak_res.get("suspicious_tags", [])

    if zw_count > 0:
        add_rule(
            18,
            "Obfuscation & De-Cloaking",
            f"Detected {zw_count} invisible zero-width Unicode character(s) ({', '.join(decloak_res.get('zero_width_types', []))}).",
            "Invisible characters were injected into the text to evade spam filters.",
        )
    if hidden_css:
        techniques = ", ".join(sorted({h["technique"] for h in hidden_css}))
        add_rule(
            16,
            "Obfuscation & De-Cloaking",
            f"Found {len(hidden_css)} hidden CSS text block(s) using: {techniques}.",
            "The email contains hidden text invisible to your eyes that may be used to confuse security filters.",
        )
    if pixels:
        add_rule(
            8,
            "Obfuscation & De-Cloaking",
            f"Detected {len(pixels)} 1x1 tracking pixel(s) in HTML body.",
            "This email embeds an invisible tracking image that notifies the sender when and where you open it.",
        )
    if susp_tags:
        add_rule(
            22,
            "Obfuscation & De-Cloaking",
            f"Static <script>/<form> tag(s) detected in {susp_tags[0]['location']}.",
            "The message or an attachment contains active script or form code that could steal credentials.",
        )

    # 4. NLP & Social Engineering Rules
    prob = nlp_res.get("phishing_probability", 0.0)
    spans = nlp_res.get("spans", [])
    tactic_counts = nlp_res.get("tactic_counts", {})
    active_tactics = [t for t, c in tactic_counts.items() if c > 0]

    if prob >= 0.70:
        add_rule(
            28,
            "NLP & Manipulation",
            f"DistilBERT phishing classifier scored {prob:.2%} phishing probability.",
            "AI language analysis detected strong patterns commonly used in phishing and scam emails.",
        )
    elif prob >= 0.45:
        add_rule(
            15,
            "NLP & Manipulation",
            f"DistilBERT phishing classifier scored {prob:.2%} phishing probability.",
            "AI language analysis flagged moderately suspicious phrasing in this message.",
        )

    if len(active_tactics) >= 2:
        pts = min(38, 12 * len(active_tactics))
        add_rule(
            pts,
            "NLP & Manipulation",
            f"Multi-tactic social engineering detected ({', '.join(active_tactics)}) across {len(spans)} sentence(s).",
            f"The message uses psychological pressure tactics ({', '.join(active_tactics)}) to rush or manipulate you into acting.",
        )
    elif len(active_tactics) == 1:
        tactic = active_tactics[0]
        pts = 18 if tactic in ("Credential/Payment", "Urgency") else 14
        add_rule(
            pts,
            "NLP & Manipulation",
            f"Social engineering tactic '{tactic}' detected in {len(spans)} sentence(s).",
            f"The email uses {tactic.lower()} language to push you into taking action.",
        )

    total_score = min(100, sum(r["points"] for r in rules))

    if total_score >= 66:
        risk_band = "High"
        if any(r["category"] == "Quishing (QR Code)" for r in rules):
            next_step = (
                "Do NOT scan the QR code or enter any details. Delete this email and, if it claims to be from a known service, "
                "open their official app or website directly."
            )
        elif "Credential/Payment" in active_tactics and not url_res:
            next_step = (
                "Do NOT process any payment, wire transfer, or sensitive request. Call the supposed sender on a known, "
                "trusted phone number (not a number in this email) to verify before taking action."
            )
        else:
            next_step = (
                "Do NOT click any links, download attachments, or reply to this email. Report it as phishing to your IT/security team "
                "and delete it from your inbox."
            )
    elif total_score >= 31:
        risk_band = "Medium"
        next_step = (
            "Proceed with caution. Verify the sender through an independent channel (such as their official website or phone number) "
            "before clicking links, scanning QR codes, or sharing information."
        )
    else:
        risk_band = "Low"
        next_step = (
            "No major phishing indicators were detected. Standard caution still applies—avoid sharing sensitive credentials "
            "unless you expected this message."
        )

    category_breakdown: dict[str, int] = {}
    for r in rules:
        cat = r["category"]
        category_breakdown[cat] = category_breakdown.get(cat, 0) + r["points"]

    return {
        "score": total_score,
        "risk_band": risk_band,
        "next_step": next_step,
        "rules": rules,
        "category_breakdown": category_breakdown,
    }
