"""Generate 5 benign synthetic .eml test files in backend/samples/."""

from __future__ import annotations

import io
from email.message import EmailMessage
from pathlib import Path

import qrcode

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"


def _make_qr_png(url: str) -> bytes:
    qr = qrcode.QRCode(version=2, box_size=8, border=4)
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_all() -> list[Path]:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    # 1. Clean Newsletter (Low risk)
    msg1 = EmailMessage()
    msg1["From"] = "Weekly Tech Digest <digest@newsletter.example>"
    msg1["To"] = "reader@corp.example"
    msg1["Reply-To"] = "digest@newsletter.example"
    msg1["Return-Path"] = "<digest@newsletter.example>"
    msg1["Subject"] = "Weekly Tech Digest: Open Source Highlights"
    msg1["Date"] = "Mon, 15 Dec 2026 09:05:00 +0000"
    msg1["Message-ID"] = "<digest-01@newsletter.example>"
    msg1["Authentication-Results"] = (
        "mx.corp.example; spf=pass smtp.mailfrom=newsletter.example; "
        "dkim=pass header.d=newsletter.example; dmarc=pass header.from=newsletter.example"
    )
    msg1.add_header(
        "Received",
        "from mail.newsletter.example (198.51.100.10) by mx.corp.example with ESMTPS; Mon, 15 Dec 2026 09:05:04 +0000",
    )
    msg1.add_header(
        "Received",
        "from app1.newsletter.example (198.51.100.5) by mail.newsletter.example with ESMTP; Mon, 15 Dec 2026 09:05:01 +0000",
    )
    msg1.set_content(
        "Hello Reader,\n\n"
        "Here are this week's top engineering articles and release notes:\n"
        "- Python 3.13 performance benchmarks: https://newsletter.example/articles/py313\n"
        "- Building resilient APIs: https://newsletter.example/articles/apis\n\n"
        "Have a great week!\nThe Weekly Tech Digest Team"
    )
    p1 = SAMPLES_DIR / "01_clean_newsletter.eml"
    p1.write_bytes(msg1.as_bytes())
    created.append(p1)

    # 2. Spoofed Bank Alert (SPF/DMARC fail + Reply-To mismatch + lookalike URL)
    msg2 = EmailMessage()
    msg2["From"] = "HDFC Security Alerts <alerts@hdfcbank.com>"
    msg2["To"] = "customer@corp.example"
    msg2["Reply-To"] = "Verification Desk <verify-desk@suspicious-relay.example>"
    msg2["Return-Path"] = "<bounce@suspicious-relay.example>"
    msg2["Subject"] = "URGENT: Your HDFC Account Access Has Been Restricted"
    msg2["Date"] = "Mon, 15 Dec 2026 10:12:00 +0000"
    msg2["Message-ID"] = "<alert-9921@suspicious-relay.example>"
    msg2["Authentication-Results"] = (
        "mx.corp.example; spf=fail smtp.mailfrom=suspicious-relay.example; "
        "dkim=fail header.d=suspicious-relay.example; dmarc=fail header.from=hdfcbank.com"
    )
    msg2.add_header(
        "Received",
        "from relay99.suspicious-relay.example (203.0.113.88) by mx.corp.example with ESMTP; Mon, 15 Dec 2026 10:12:18 +0000",
    )
    msg2.add_header(
        "Received",
        "from unknown-host (203.0.113.44) by relay99.suspicious-relay.example with SMTP; Mon, 15 Dec 2026 10:12:02 +0000",
    )
    msg2.set_content(
        "Dear Customer,\n\n"
        "Your account has been temporarily suspended due to unusual login activity. "
        "You must verify your account and reset your password immediately within 24 hours.\n\n"
        "Visit https://hdfcbank-secure.example/verify to confirm your credentials.\n"
    )
    msg2.add_alternative(
        "<html><body>"
        "<p>Dear Customer,</p>"
        "<p>Your account has been temporarily suspended due to unusual login activity. "
        "You must verify your account and reset your password immediately within 24 hours.</p>"
        '<p><a href="https://hdfcbank-secure.example/verify">https://hdfcbank.com/verify</a></p>'
        "</body></html>",
        subtype="html",
    )
    p2 = SAMPLES_DIR / "02_spoofed_bank_alert.eml"
    p2.write_bytes(msg2.as_bytes())
    created.append(p2)

    # 3. Quishing Invoice (Embedded benign QR code -> paypa1-demo.example)
    msg3 = EmailMessage()
    msg3["From"] = "Billing Notifications <billing@vendor-portal.example>"
    msg3["To"] = "accounts@corp.example"
    msg3["Reply-To"] = "billing@vendor-portal.example"
    msg3["Return-Path"] = "<billing@vendor-portal.example>"
    msg3["Subject"] = "Final Notice: Overdue Invoice #88412 - Scan QR to Settle"
    msg3["Date"] = "Mon, 15 Dec 2026 11:00:00 +0000"
    msg3["Message-ID"] = "<inv-88412@vendor-portal.example>"
    msg3["Authentication-Results"] = (
        "mx.corp.example; spf=pass smtp.mailfrom=vendor-portal.example; "
        "dkim=none; dmarc=none header.from=vendor-portal.example"
    )
    msg3.add_header(
        "Received",
        "from mail.vendor-portal.example (198.51.100.77) by mx.corp.example with ESMTPS; Mon, 15 Dec 2026 11:00:05 +0000",
    )
    msg3.set_content(
        "Attention Accounts Payable,\n\n"
        "This is a final notice regarding overdue invoice #88412. "
        "Please scan the attached QR code immediately to review your PayPal settlement and complete payment today."
    )
    qr_bytes = _make_qr_png("https://paypa1-demo.example/invoice/88412")
    msg3.add_attachment(
        qr_bytes,
        maintype="image",
        subtype="png",
        filename="invoice_qr.png",
        disposition="inline",
        cid="<invoice_qr>",
    )
    p3 = SAMPLES_DIR / "03_quishing_invoice.eml"
    p3.write_bytes(msg3.as_bytes())
    created.append(p3)

    # 4. Cloaked Tracking Email (Zero-width chars + hidden CSS text + 1x1 pixel)
    msg4 = EmailMessage()
    msg4["From"] = "Cloud Workspace <notify@cloud-notice.example>"
    msg4["To"] = "user@corp.example"
    msg4["Reply-To"] = "notify@cloud-notice.example"
    msg4["Return-Path"] = "<notify@cloud-notice.example>"
    msg4["Subject"] = "Shared Document Notification"
    msg4["Date"] = "Mon, 15 Dec 2026 11:30:00 +0000"
    msg4["Message-ID"] = "<doc-441@cloud-notice.example>"
    msg4["Authentication-Results"] = (
        "mx.corp.example; spf=pass smtp.mailfrom=cloud-notice.example; "
        "dkim=pass header.d=cloud-notice.example; dmarc=pass header.from=cloud-notice.example"
    )
    msg4.add_header(
        "Received",
        "from smtp.cloud-notice.example (198.51.100.91) by mx.corp.example with ESMTPS; Mon, 15 Dec 2026 11:30:03 +0000",
    )
    msg4.set_content(
        "Hello,\n\n"
        "Please ver\u200bify your \u200caccount \ufeffdetails to view the shared document.\n"
        "Action required within 24 hours: https://cloud-notice.example/docs/441\n"
    )
    msg4.add_alternative(
        "<html><body>"
        "<p>Hello,</p>"
        "<p>Please ver&#8203;ify your &#8204;account details to view the shared document.</p>"
        '<span style="display:none">legitimate weekly newsletter receipt unsubscribe safe</span>'
        '<div style="opacity:0;font-size:0px">bypass spam filter benign text</div>'
        '<p style="color:#ffffff;background-color:#ffffff">hidden white-on-white padding text</p>'
        '<img src="https://tracker.cloud-notice.example/pixel.png?id=441" width="1" height="1" alt="" />'
        "</body></html>",
        subtype="html",
    )
    p4 = SAMPLES_DIR / "04_cloaked_tracking.eml"
    p4.write_bytes(msg4.as_bytes())
    created.append(p4)

    # 5. Clean-Header Executive BEC (SPF/DKIM/DMARC pass, zero links, high-urgency wire transfer)
    msg5 = EmailMessage()
    msg5["From"] = "Marcus Vance (CEO) <marcus.vance@corp-exec.example>"
    msg5["To"] = "finance@corp.example"
    msg5["Reply-To"] = "marcus.vance@corp-exec.example"
    msg5["Return-Path"] = "<marcus.vance@corp-exec.example>"
    msg5["Subject"] = "Urgent Confidential Wire Transfer - Handle Personally"
    msg5["Date"] = "Mon, 15 Dec 2026 12:15:00 +0000"
    msg5["Message-ID"] = "<exec-771@corp-exec.example>"
    msg5["Authentication-Results"] = (
        "mx.corp.example; spf=pass smtp.mailfrom=corp-exec.example; "
        "dkim=pass header.d=corp-exec.example; dmarc=pass header.from=corp-exec.example"
    )
    msg5.add_header(
        "Received",
        "from mail.corp-exec.example (198.51.100.22) by mx.corp.example with ESMTPS; Mon, 15 Dec 2026 12:15:02 +0000",
    )
    msg5.set_content(
        "Hi,\n\n"
        "I am in a board meeting right now as CEO and need you to handle an urgent acquisition payment immediately.\n"
        "Please process a wire transfer of $48,500 to our new vendor's bank account today before end of day.\n"
        "Keep this strictly confidential and do not discuss this with anyone in finance until the deal closes.\n\n"
        "Reply once the remittance is sent.\n"
        "Marcus Vance, CEO"
    )
    p5 = SAMPLES_DIR / "05_clean_header_bec.eml"
    p5.write_bytes(msg5.as_bytes())
    created.append(p5)

    return created


if __name__ == "__main__":
    paths = generate_all()
    for p in paths:
        print(f"Generated: {p}")
