"""De-cloaking engine: zero-width chars, hidden CSS text, 1x1 pixels, HTML/SVG scripts, and QR codes."""

from __future__ import annotations

import io
import re
from typing import Any

import cv2
import numpy as np
from bs4 import BeautifulSoup
from PIL import Image

ZERO_WIDTH_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE (BOM)",
    "\u2060": "WORD JOINER",
    "\u00ad": "SOFT HYPHEN",
    "\u180e": "MONGOLIAN VOWEL SEPARATOR",
}

ZERO_WIDTH_RE = re.compile("[" + "".join(re.escape(c) for c in ZERO_WIDTH_CHARS) + "]")
_INVISIBLE_SPACER_RE = re.compile(r"[\u034f\u2800\u3164\u115f\u1160\xa0]+")


_PREHEADER_HINT_RE = re.compile(r"preheader|preview[-_]?text", re.I)
_RISKY_HIDDEN_TEXT_RE = re.compile(
    r"\b(password|passcode|otp|verify|verification|urgent|immediately|suspended|locked|wire transfer|invoice|bypass|spam|phish|login|sign in|unsubscribe safe|receipt)\b",
    re.I,
)
_WHITE_BG_RE = re.compile(r"background(-color)?:(#fff(fff)?|white|rgb\(255,255,255\))(;|$)", re.I)
_ANY_NONWHITE_BG_RE = re.compile(r"background(-color)?:(?!#fff(fff)?\b|white\b|rgb\(255,255,255\)|transparent\b|none\b)[^;]+", re.I)


def _has_colored_ancestor_bg(tag: Any) -> bool:
    """Return True if the tag or any ancestor defines a non-white background."""
    curr = tag
    while curr is not None and getattr(curr, "name", None):
        bgcolor = str(curr.get("bgcolor", "")).strip().lower()
        if bgcolor and bgcolor not in ("#fff", "#ffffff", "white", "transparent"):
            return True
        style = re.sub(r"\s+", "", str(curr.get("style", "")).lower())
        if _ANY_NONWHITE_BG_RE.search(style):
            return True
        curr = curr.parent
    return False


def _is_hidden_style(style: str, tag: Any = None) -> str | None:
    """Return hiding technique name if inline CSS hides text suspiciously, else None."""
    if not style:
        return None
    s = re.sub(r"\s+", "", style.lower())
    if "display:none" in s:
        return "display:none"
    if "visibility:hidden" in s:
        return "visibility:hidden"
    if re.search(r"opacity:0(\.0+)?(;|$)", s):
        return "opacity:0"
    if re.search(r"font-size:0(px|pt|em|rem)?(;|$)", s):
        return "font-size:0"
    if re.search(r"(^|;)color:(#fff(fff)?|white|rgb\(255,255,255\))(;|$)", s):
        if _WHITE_BG_RE.search(s):
            return "white-on-white"
        if "background" not in s and (tag is None or not _has_colored_ancestor_bg(tag)):
            return "white-on-white"
    if re.search(r"(left|text-indent):-\d{3,}px", s):
        return "off-screen-positioning"
    return None


def _is_risky_hidden_css(tag: Any, technique: str, style: str, text_content: str) -> bool:
    """Distinguish genuinely risky hidden CSS from normal responsive/preheader layout CSS."""
    if _is_benign_marketing_preheader(tag, style, text_content):
        return False

    # High-signal cloaking techniques are always suspicious
    if technique in ("opacity:0", "white-on-white", "off-screen-positioning", "visibility:hidden"):
        return True

    # For display:none and font-size:0 (widely used in responsive email templates),
    # flag only if it hides links, evasion/phishing keywords, or large text blocks.
    if tag.find("a", href=True):
        return True
    if _RISKY_HIDDEN_TEXT_RE.search(text_content):
        return True
    if len(text_content) > 220:
        return True
    return False


def _is_benign_marketing_preheader(tag: Any, style: str, text_content: str) -> bool:
    """Identify standard ESP preheader/preview blocks used in legitimate marketing emails."""
    if tag.find("a", href=True):
        return False
    if _RISKY_HIDDEN_TEXT_RE.search(text_content):
        return False

    s = re.sub(r"\s+", "", style.lower())
    attrs_str = " ".join(
        [
            str(tag.get("id", "")),
            " ".join(tag.get("class", []) if isinstance(tag.get("class"), list) else [str(tag.get("class", ""))]),
        ]
    )
    has_preheader_attr = bool(_PREHEADER_HINT_RE.search(attrs_str))
    has_esp_preheader_css = (
        "mso-hide:all" in s
        or "max-height:0" in s
        or "max-width:0" in s
        or ("font-size:1px" in s and ("display:none" in s or "overflow:hidden" in s or "opacity:0" in s))
        or ("line-height:1px" in s and ("display:none" in s or "overflow:hidden" in s or "opacity:0" in s))
    )
    return (has_preheader_attr or has_esp_preheader_css) and len(text_content) <= 220


def _count_obfuscating_zero_width(text: str) -> tuple[int, list[str]]:
    """Count zero-width chars used to split/obfuscate words (ignoring preheader padding clusters)."""
    matches = list(ZERO_WIDTH_RE.finditer(text))
    if not matches:
        return 0, []

    positions = [m.start() for m in matches]
    obfuscating: list[str] = []
    n = len(text)

    for m in matches:
        idx = m.start()
        # Ignore padding clusters: >= 4 zero-width chars within 16 chars that have no letters between them
        window = text[max(0, idx - 8) : min(n, idx + 9)]
        zw_in_window = len(ZERO_WIDTH_RE.findall(window))
        if zw_in_window >= 4 and not any(ch.isalnum() for ch in window):
            continue

        prev_ch = text[idx - 1] if idx > 0 else " "
        next_ch = text[idx + 1] if idx + 1 < n else " "
        prev_is_space = prev_ch.isspace() or prev_ch == "\xa0" or prev_ch in ZERO_WIDTH_CHARS
        next_is_space = next_ch.isspace() or next_ch == "\xa0" or next_ch in ZERO_WIDTH_CHARS
        if not (prev_is_space and next_is_space):
            obfuscating.append(m.group(0))

    types = sorted({ZERO_WIDTH_CHARS[c] for c in obfuscating if c in ZERO_WIDTH_CHARS})
    return len(obfuscating), types


def _is_tracking_pixel(tag: Any) -> bool:
    """Check if an <img> tag is a 1x1 or 0x0 tracking pixel."""
    w = str(tag.get("width", "")).strip().lower().replace("px", "")
    h = str(tag.get("height", "")).strip().lower().replace("px", "")
    style = re.sub(r"\s+", "", str(tag.get("style", "")).lower())

    try:
        if w.isdigit() and int(w) <= 1 and h.isdigit() and int(h) <= 1:
            return True
    except ValueError:
        pass

    if re.search(r"width:[01]px", style) and re.search(r"height:[01]px", style):
        return True
    return False


def _decode_qr_from_bytes(img_bytes: bytes) -> list[str]:
    """Decode QR codes from raw image bytes using multi-pass cv2.QRCodeDetector."""
    decoded_urls: list[str] = []
    try:
        raw_img = Image.open(io.BytesIO(img_bytes))
        # Composite transparent PNGs onto white so black-on-transparent QR codes don't turn solid black
        if raw_img.mode in ("RGBA", "LA") or (
            raw_img.mode == "P" and "transparency" in raw_img.info
        ):
            rgba = raw_img.convert("RGBA")
            white_bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
            pil_img = Image.alpha_composite(white_bg, rgba).convert("RGB")
        else:
            pil_img = raw_img.convert("RGB")

        # Add white padding around image to improve QR detection on tight crops
        padded = Image.new("RGB", (pil_img.width + 48, pil_img.height + 48), (255, 255, 255))
        padded.paste(pil_img, (24, 24))
        arr = np.array(padded)
        bgr = cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)

        detector = cv2.QRCodeDetector()

        def _try_decode(mat: Any) -> None:
            val, _, _ = detector.detectAndDecode(mat)
            if val and val.strip():
                decoded_urls.append(val.strip())
                return
            ok, values, _, _ = detector.detectAndDecodeMulti(mat)
            if ok and values:
                for v in values:
                    if v and v.strip():
                        decoded_urls.append(v.strip())

        # Pass 1: Original padded BGR
        _try_decode(bgr)

        # Pass 2: Grayscale + Otsu threshold (normal & inverted)
        if not decoded_urls:
            gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
            _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            _try_decode(otsu)
            if not decoded_urls:
                _try_decode(cv2.bitwise_not(otsu))

        # Pass 3: Upscale 2x for small thumbnails (e.g. Gmail attachment previews)
        if not decoded_urls and max(bgr.shape[:2]) < 900:
            up = cv2.resize(bgr, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
            _try_decode(up)

        # Pass 4: Downscale very large images
        if not decoded_urls and max(bgr.shape[:2]) > 1400:
            scale = 1000.0 / max(bgr.shape[:2])
            down = cv2.resize(bgr, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA)
            _try_decode(down)
    except Exception:
        pass
    return list(dict.fromkeys(decoded_urls))


def analyze_decloak(
    plain_text: str,
    raw_html: str,
    attachments: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run de-cloaking, tracking pixel, attachment static tag, and QR extraction."""
    hidden_css_snippets: list[dict[str, str]] = []
    tracking_pixels: list[dict[str, str]] = []
    suspicious_tags: list[dict[str, str]] = []
    qr_findings: list[dict[str, str]] = []
    qr_urls: list[str] = []

    visible_html_text = ""
    if raw_html:
        soup = BeautifulSoup(raw_html, "lxml")

        # Static <script> / <form> detection in inline HTML
        for tag in soup.find_all(["script", "form"]):
            suspicious_tags.append(
                {
                    "location": "inline_html",
                    "tag": tag.name,
                    "snippet": str(tag)[:200],
                }
            )

        # Tracking pixels
        for img in soup.find_all("img"):
            if _is_tracking_pixel(img):
                tracking_pixels.append(
                    {
                        "src": str(img.get("src", "")),
                        "alt": str(img.get("alt", "")),
                    }
                )

        # Hidden CSS text (filtering out empty/spacer blocks and standard ESP preheaders)
        seen_hidden: set[tuple[str, str]] = set()
        for tag in soup.find_all(style=True):
            raw_style = str(tag.get("style", ""))
            technique = _is_hidden_style(raw_style, tag=tag)
            if technique:
                # font-size:0 on a layout container wrapping tables/divs/images is standard inline-block gap removal
                if technique == "font-size:0" and tag.find(["table", "tr", "td", "div", "img", "a"]):
                    continue
                raw_text = tag.get_text(" ", strip=True)
                clean_text = _INVISIBLE_SPACER_RE.sub(" ", ZERO_WIDTH_RE.sub("", raw_text))
                text_content = " ".join(clean_text.split())
                if not text_content:
                    continue
                if not _is_risky_hidden_css(tag, technique, raw_style, text_content):
                    continue
                key = (technique, text_content[:300])
                if key not in seen_hidden:
                    seen_hidden.add(key)
                    hidden_css_snippets.append(
                        {
                            "technique": technique,
                            "text": text_content[:300],
                        }
                    )

        # Extract text from HTML (excluding script/style tags)
        for s_tag in soup(["script", "style"]):
            s_tag.decompose()
        visible_html_text = soup.get_text("\n", strip=True)

    # Combine plain_text and visible_html_text, preferring plain_text if rich
    raw_combined = plain_text if len(plain_text) >= len(visible_html_text) * 0.5 else visible_html_text
    if not raw_combined:
        raw_combined = visible_html_text or plain_text

    # Zero-width character detection (ignore pure &zwnj;&nbsp; preheader spacer runs)
    zero_width_count, zero_width_types = _count_obfuscating_zero_width(raw_combined)
    decloaked_text = ZERO_WIDTH_RE.sub("", raw_combined)

    # Inspect attachments statically
    for att in attachments:
        fname = att.get("filename", "")
        ctype = att.get("content_type", "").lower()
        data = att.get("data", b"")

        # Static <script>/<form> in .html / .svg attachments
        if ctype in ("text/html", "image/svg+xml") or fname.lower().endswith((".html", ".htm", ".svg")):
            try:
                text_att = data.decode("utf-8", errors="replace")
                att_soup = BeautifulSoup(text_att, "lxml")
                for tag in att_soup.find_all(["script", "form"]):
                    suspicious_tags.append(
                        {
                            "location": f"attachment:{fname}",
                            "tag": tag.name,
                            "snippet": str(tag)[:200],
                        }
                    )
            except Exception:
                pass

        # QR code decoding on embedded images
        if ctype.startswith("image/") or fname.lower().endswith((".png", ".jpg", ".jpeg", ".bmp", ".webp")):
            if ctype != "image/svg+xml":
                decoded_list = _decode_qr_from_bytes(data)
                for val in decoded_list:
                    qr_findings.append({"filename": fname, "decoded": val})
                    if val.startswith(("http://", "https://")) or "." in val:
                        qr_urls.append(val)

    return {
        "zero_width_count": zero_width_count,
        "zero_width_types": zero_width_types,
        "hidden_css_snippets": hidden_css_snippets,
        "tracking_pixels": tracking_pixels,
        "suspicious_tags": suspicious_tags,
        "qr_findings": qr_findings,
        "qr_urls": qr_urls,
        "decloaked_text": decloaked_text,
    }
