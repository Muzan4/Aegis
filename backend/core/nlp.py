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
        (re.compile(r"\b(ceo|cfo|cto|president|managing director|chief executive officer|board of directors)\b", re.I), "Invokes executive authority"),
        (re.compile(r"\b(security team|it department|compliance|legal department|fraud department|regulator|tax authority)\b", re.I), "Impersonates institutional or security authority"),
    ],
    "Credential/Payment": [
        (re.compile(r"\b(wire transfer|bank transfer|swift|iban|routing number|account number|remittance|beneficiary)\b", re.I), "Requests high-risk financial/wire transfer"),
        (re.compile(r"\b(verify your (account|identity|password)|reset your password|confirm your credentials|log ?in|sign ?in|otp|pin code)\b", re.I), "Solicits credentials or account verification"),
        (re.compile(r"\b(invoice|payment|gift card|crypto|bitcoin|settlement)\b", re.I), "References payment or financial transaction"),
    ],
    "Isolation": [
        (re.compile(r"\b(strictly confidential|keep this confidential|strictly private|keep this between us|do not (share|discuss|forward|tell)|don'?t mention)\b", re.I), "Discourages verification with colleagues"),
        (re.compile(r"\b(off the record|handle personally|bypass normal|just between us|in confidence)\b", re.I), "Encourages bypassing standard approval channels"),
    ],
}


_PROMO_BOILERPLATE_RE = re.compile(
    r"\b(unsubscribe|opt[- ]out|view in browser|manage preferences|email preferences|stop receiving these emails|privacy policy)\b",
    re.I,
)
_RAW_URL_RE = re.compile(r"<?https?://[^\s>]+>?", re.I)


def _clean_text_for_model(text: str) -> str:
    """Strip raw tracking URLs and excessive whitespace so DistilBERT evaluates prose, not URL tokens."""
    cleaned = _RAW_URL_RE.sub(" ", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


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
            top_k=None,
            truncation=True,
            max_length=512,
        )
        logger.info("Loaded NLP model %s", MODEL_ID)
        return True
    except Exception as exc:
        logger.warning("Failed to load NLP model %s: %s", MODEL_ID, exc)
        _classifier = None
        return False


_JOB_LISTING_RE = re.compile(
    r"\b(is hiring|hiring|job alert|apply now|view job|salary|vacancy|openings?|full[- ]time|recruiter|glassdoor|naukri|indeed)\b",
    re.I,
)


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
            if tactic == "Authority" and _JOB_LISTING_RE.search(stripped):
                continue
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
    """Score de-cloaked text with DistilBERT and calibrate against social-engineering spans."""
    if _classifier is None and not _model_load_attempted:
        init_nlp_model()

    cleaned_body = _clean_text_for_model(decloaked_text)
    cleaned_subject = _clean_text_for_model(subject)
    combined = f"{cleaned_subject}\n{cleaned_body}".strip() if cleaned_subject else cleaned_body
    raw_model_prob = 0.0
    model_label = "legitimate"
    model_loaded = _classifier is not None

    if _classifier is not None and combined:
        try:
            outputs = _classifier(combined[:2000])
            # top_k=None returns [[{label, score}, ...]]; handle both nested and flat list
            scores_list = outputs[0] if outputs and isinstance(outputs[0], list) else outputs
            phish_sum = 0.0
            legit_sum = 0.0
            for item in scores_list:
                lbl = str(item.get("label", "")).upper()
                sc = float(item.get("score", 0.0))
                # cybersectony/phishing-email-detection-distilbert_v2.1:
                # LABEL_0 = legitimate email, LABEL_2 = legitimate URL
                # LABEL_1 = phishing/spam email, LABEL_3 = phishing URL
                if lbl in ("LABEL_1", "LABEL_3") or any(
                    tok in lbl.lower() for tok in ("phish", "spam", "malicious")
                ):
                    phish_sum += sc
                else:
                    legit_sum += sc
            total = phish_sum + legit_sum
            raw_model_prob = (phish_sum / total) if total > 0 else 0.0
        except Exception as exc:
            logger.warning("NLP inference failed: %s", exc)
            model_loaded = False

    spans = _detect_tactic_spans(decloaked_text)
    tactics_found = {s["tactic"] for s in spans}
    has_promo_boilerplate = bool(_PROMO_BOILERPLATE_RE.search(decloaked_text or ""))

    if model_loaded:
        if len(tactics_found) >= 2:
            span_boost = min(0.95, 0.55 + 0.15 * len(tactics_found))
            phishing_prob = max(raw_model_prob, span_boost)
        elif len(tactics_found) == 1:
            span_prior = 0.55 if next(iter(tactics_found)) in ("Urgency", "Credential/Payment") else 0.45
            phishing_prob = 0.65 * raw_model_prob + 0.35 * span_prior
        else:
            # Zero social-engineering tactics detected: dampen out-of-distribution / promo spam bias
            if has_promo_boilerplate:
                phishing_prob = min(0.25, raw_model_prob * 0.25)
            else:
                phishing_prob = min(0.38, raw_model_prob * 0.38)
    else:
        # Heuristic fallback probability if model couldn't be loaded offline
        if spans:
            phishing_prob = min(0.85, 0.25 + 0.15 * len(tactics_found))
        else:
            phishing_prob = 0.0

    model_label = "phishing" if phishing_prob >= 0.5 else "legitimate"

    return {
        "model_id": MODEL_ID,
        "model_loaded": model_loaded,
        "phishing_probability": round(phishing_prob, 4),
        "raw_model_probability": round(raw_model_prob, 4),
        "model_label": model_label,
        "spans": spans,
        "tactic_counts": {
            tactic: sum(1 for s in spans if s["tactic"] == tactic)
            for tactic in ("Urgency", "Authority", "Credential/Payment", "Isolation")
        },
    }
