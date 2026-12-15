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


def _is_hidden_style(style: str) -> str | None:
    """Return hiding technique name if inline CSS hides text, else None."""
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
        if "background" not in s or re.search(r"background(-color)?:(#fff(fff)?|white|rgb\(255,255,255\))", s):
            return "white-on-white"
    if re.search(r"(left|text-indent):-\d{3,}px", s):
        return "off-screen-positioning"
    return None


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
    """Decode QR codes from raw image bytes using cv2.QRCodeDetector."""
    decoded_urls: list[str] = []
    try:
        pil_img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
        # Add white padding around image to improve QR detection on tight crops
        padded = Image.new("RGB", (pil_img.width + 40, pil_img.height + 40), (255, 255, 255))
        padded.paste(pil_img, (20, 20))
        arr = np.array(padded)
        bgr = cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)

        detector = cv2.QRCodeDetector()
        val, _, _ = detector.detectAndDecode(bgr)
        if val:
            decoded_urls.append(val.strip())
        else:
            ok, values, _, _ = detector.detectAndDecodeMulti(bgr)
            if ok and values:
                for v in values:
                    if v and v.strip():
                        decoded_urls.append(v.strip())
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

        # Hidden CSS text
        for tag in soup.find_all(style=True):
            technique = _is_hidden_style(str(tag.get("style", "")))
            if technique:
                text_content = " ".join(tag.get_text(" ", strip=True).split())
                if text_content:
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

    # Zero-width character detection
    zw_matches = list(ZERO_WIDTH_RE.finditer(raw_combined))
    zero_width_count = len(zw_matches)
    zero_width_types = sorted({ZERO_WIDTH_CHARS[m.group(0)] for m in zw_matches if m.group(0) in ZERO_WIDTH_CHARS})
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
