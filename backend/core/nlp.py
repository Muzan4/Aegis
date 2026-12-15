"""NLP phishing classifier (DistilBERT) + sentence-level social-engineering span detector."""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

MODEL_ID = "cybersectony/phishing-email-detection-distilbert_v2.1"
_classifier: Any = None
_model_load_attempted = False

TACTIC_PATTERNS: dict[str, list[tuple[re.Pattern[str], str]]] = {
    "Urgency": [
        (re.compile(r"\b(urgent|urgently|immediately|asap|right away|without delay)\b", re.I), "Creates artificial time pressure"),
        (re.compile(r"\b(within \d+ hours?|by end of day|eod|today only|expires? (soon|today)|final notice|last chance)\b", re.I), "Imposes a tight deadline"),
        (re.compile(r"\b(suspended|locked|deactivated|terminated|action required|time[- ]sensitive)\b", re.I), "Threatens imminent account/service loss"),
    ],
    "Authority": [
        (re.compile(r"\b(ceo|cfo|cto|president|managing director|executive|board of directors)\b", re.I), "Invokes executive authority"),
        (re.compile(r"\b(security team|it department|compliance|legal department|fraud department|regulator|tax authority)\b", re.I), "Impersonates institutional or security authority"),
    ],
    "Credential/Payment": [
        (re.compile(r"\b(wire transfer|bank transfer|swift|iban|routing number|account number|remittance|beneficiary)\b", re.I), "Requests high-risk financial/wire transfer"),
        (re.compile(r"\b(verify your (account|identity|password)|reset your password|confirm your credentials|log ?in|sign ?in|otp|pin code)\b", re.I), "Solicits credentials or account verification"),
        (re.compile(r"\b(invoice|payment|gift card|crypto|bitcoin|settlement)\b", re.I), "References payment or financial transaction"),
    ],
    "Isolation": [
        (re.compile(r"\b(confidential|strictly private|keep this between us|do not (share|discuss|forward|tell)|don'?t mention)\b", re.I), "Discourages verification with colleagues"),
        (re.compile(r"\b(off the record|handle personally|bypass normal|just between us|in confidence)\b", re.I), "Encourages bypassing standard approval channels"),
    ],
}


def init_nlp_model() -> bool:
    """Load DistilBERT phishing classifier once at startup."""
    global _classifier, _model_load_attempted
    if _classifier is not None:
        return True
    if _model_load_attempted:
        return False
    _model_load_attempted = True
    try:
        from transformers import pipeline

        _classifier = pipeline(
            "text-classification",
            model=MODEL_ID,
            tokenizer=MODEL_ID,
            truncation=True,
            max_length=512,
        )
        logger.info("Loaded NLP model %s", MODEL_ID)
        return True
    except Exception as exc:
        logger.warning("Failed to load NLP model %s: %s", MODEL_ID, exc)
        _classifier = None
        return False


def _detect_tactic_spans(text: str) -> list[dict[str, Any]]:
    """Detect sentence-level social-engineering spans with exact character offsets."""
    if not text:
        return []

    spans: list[dict[str, Any]] = []
    # Split into sentences/lines preserving exact character offsets
    for match in re.finditer(r"[^\n.!?]+(?:[.!?]+|\n|$)", text):
        raw_seg = match.group(0)
        stripped = raw_seg.strip()
        if len(stripped) < 8:
            continue

        leading_ws = len(raw_seg) - len(raw_seg.lstrip())
        start = match.start() + leading_ws
        end = start + len(stripped)

        best_tactic: str | None = None
        best_reason = ""
        best_hits = 0

        for tactic, rules in TACTIC_PATTERNS.items():
            hits = 0
            reasons: list[str] = []
            for pattern, reason in rules:
                if pattern.search(stripped):
                    hits += 1
                    reasons.append(reason)
            if hits > best_hits:
                best_hits = hits
                best_tactic = tactic
                best_reason = "; ".join(reasons)

        if best_tactic:
            confidence = min(0.95, 0.65 + 0.15 * best_hits)
            spans.append(
                {
                    "text": stripped,
                    "tactic": best_tactic,
                    "start": start,
                    "end": end,
                    "confidence": round(confidence, 2),
                    "reason": best_reason,
                }
            )

    return spans


def analyze_nlp(decloaked_text: str, subject: str = "") -> dict[str, Any]:
    """Score de-cloaked text with DistilBERT and extract social-engineering spans."""
    if _classifier is None and not _model_load_attempted:
        init_nlp_model()

    combined = f"{subject}\n{decloaked_text}".strip() if subject else decloaked_text.strip()
    phishing_prob = 0.0
    model_label = "legitimate"
    model_loaded = _classifier is not None

    if _classifier is not None and combined:
        try:
            res = _classifier(combined[:2000])[0]
            raw_label = str(res.get("label", "")).lower()
            score = float(res.get("score", 0.0))
            if any(tok in raw_label for tok in ("phish", "spam", "malicious", "1")):
                phishing_prob = score
            else:
                phishing_prob = 1.0 - score
            model_label = "phishing" if phishing_prob >= 0.5 else "legitimate"
        except Exception as exc:
            logger.warning("NLP inference failed: %s", exc)
            model_loaded = False

    spans = _detect_tactic_spans(decloaked_text)

    # Heuristic fallback probability if model couldn't be loaded offline
    if not model_loaded and spans:
        tactics_found = {s["tactic"] for s in spans}
        phishing_prob = min(0.85, 0.25 + 0.15 * len(tactics_found))
        model_label = "phishing" if phishing_prob >= 0.5 else "legitimate"

    return {
        "model_id": MODEL_ID,
        "model_loaded": model_loaded,
        "phishing_probability": round(phishing_prob, 4),
        "model_label": model_label,
        "spans": spans,
        "tactic_counts": {
            tactic: sum(1 for s in spans if s["tactic"] == tactic)
            for tactic in ("Urgency", "Authority", "Credential/Payment", "Isolation")
        },
    }
