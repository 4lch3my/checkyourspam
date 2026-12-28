from __future__ import annotations

import hashlib
from email.message import EmailMessage

from app.analyzers.email_parser import (
    detect_free_webmail_impersonation,
    detect_unicode_anomalies,
    extract_crypto_addresses,
    extract_phone_numbers,
    parse_email,
    prioritize_links,
)
from app.models import ExtractedLink


def test_eml_attachment_unwrapping_and_auth() -> None:
    inner = EmailMessage()
    inner["From"] = "PayPal Support <alerts@paypa1-verify.xyz>"
    inner["Reply-To"] = "collect@evil-drop.top"
    inner["Subject"] = "Urgent: Account Suspended"
    inner["Authentication-Results"] = "mx.example.org; spf=fail; dkim=fail; dmarc=fail"
    inner["Received"] = "from mail.attacker.test ([93.184.216.34]) by mx.example.org"
    inner.set_content("Please verify your account.")
    inner.add_alternative(
        '<p>Visit <a href="https://paypa1-verify.xyz/login">https://www.paypal.com/security</a></p>',
        subtype="html",
    )

    outer = EmailMessage()
    outer["From"] = "alice@gmail.com"
    outer["To"] = "check@checkyourspam.online"
    outer["Subject"] = "Is this real?"
    outer.set_content("Attached suspicious email.")
    outer.add_attachment(
        inner.as_bytes(),
        maintype="message",
        subtype="rfc822",
        filename="suspect.eml",
    )

    parsed = parse_email(outer.as_bytes(), "alice@gmail.com")
    assert parsed.analysis_mode == "eml_attachment"
    assert parsed.from_domain == "paypa1-verify.xyz"
    assert parsed.reply_to_domain == "evil-drop.top"
    assert parsed.auth.spf == "fail"
    assert parsed.auth.dkim == "fail"
    assert parsed.auth.dmarc == "fail"
    assert parsed.originating_ip == "93.184.216.34"
    assert any(l.anchor_mismatch for l in parsed.links)


def test_inline_forward_detection() -> None:
    msg = EmailMessage()
    msg["From"] = "bob@gmail.com"
    msg["To"] = "check@checkyourspam.online"
    msg["Subject"] = "Fwd: Action required"
    msg.set_content(
        "Hey can you check this?\n\n"
        "---------- Forwarded message ---------\n"
        "From: Billing <billing@fake-courier.top>\n"
        "Subject: Package Fee Due\n\n"
        "Pay here: https://fake-courier.top/pay\n"
    )

    parsed = parse_email(msg.as_bytes(), "bob@gmail.com")
    assert parsed.analysis_mode == "inline_forward"
    assert parsed.from_domain == "fake-courier.top"
    assert "Package Fee Due" in parsed.subject
    assert any("stripped" in w.lower() for w in parsed.header_warnings)


def test_attachment_magic_byte_mismatch_and_sha256() -> None:
    fake_pdf = b"MZ\x90\x00\x03\x00\x00\x00fake-executable-bytes"
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "check@checkyourspam.online"
    msg["Subject"] = "Invoice attached"
    msg.set_content("See attached invoice.")
    msg.add_attachment(
        fake_pdf,
        maintype="application",
        subtype="pdf",
        filename="invoice.pdf",
    )

    parsed = parse_email(msg.as_bytes(), "sender@example.com")
    assert len(parsed.attachments) == 1
    att = parsed.attachments[0]
    assert att.detected_type == "pe"
    assert att.extension_mismatch is True
    assert att.sha256 == hashlib.sha256(fake_pdf).hexdigest()


def test_smart_link_prioritization_filters_noise() -> None:
    links = [
        ExtractedLink(url="https://example.com/logo.png", source="html_href", anchor_text="Logo"),
        ExtractedLink(url="https://www.facebook.com/company", source="html_href", anchor_text="Facebook"),
        ExtractedLink(url="https://example.com/unsubscribe", source="html_href", anchor_text="Unsubscribe"),
        ExtractedLink(url="https://evil.test/login", source="html_href", anchor_text="Verify your account"),
        ExtractedLink(url="https://qr.test/pay", source="qr_code", anchor_text="QR"),
        ExtractedLink(url="https://phish.test/x", source="html_href", anchor_text="https://paypal.com", anchor_mismatch=True),
    ]
    top = prioritize_links(links, max_links=3)
    urls = [l.url for l in top]
    assert urls == ["https://phish.test/x", "https://qr.test/pay", "https://evil.test/login"]


def test_unicode_anomalies_and_linkless_scam_detectors() -> None:
    # Zero-width obfuscation + mixed Latin/Cyrillic homoglyph ('а' is U+0430)
    anomalies = detect_unicode_anomalies("P\u200ba\u200by\u200bPаl verify\u202e")
    joined = " ".join(anomalies).lower()
    assert "zero-width" in joined
    assert "bidi" in joined
    assert "mixed-script" in joined

    phones = extract_phone_numbers("Call billing support at 1-800-555-0199 or +44 20 7946 0958 today.")
    assert len(phones) == 2

    crypto = extract_crypto_addresses(
        "Send BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or ETH to 0x71C7656EC7ab88b098defB751B7401B5f6d8976F."
    )
    assert len(crypto) == 2

    assert detect_free_webmail_impersonation("PayPal Billing", "gmail.com", "Invoice due") is not None
    assert detect_free_webmail_impersonation("Alice", "gmail.com", "Coffee tomorrow?") is None
