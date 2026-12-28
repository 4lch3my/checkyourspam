from __future__ import annotations

import base64

from app.models import (
    AIAnalysis,
    AnalysisReport,
    AuthResult,
    DomainIntel,
    IOCSummary,
    OSINTResult,
    ParsedEmail,
    RiskSignal,
    ScreenshotResult,
    URLAnalysis,
)
from app.reporting.renderer import render_report_emails


def test_render_report_dual_audience_defanged_and_escaped() -> None:
    fake_img_b64 = base64.b64encode(b"\xff\xd8\xff\xe0fakejpeg").decode("ascii")
    xss_payload = "<script>alert(1)</script>"

    report = AnalysisReport(
        job_id="job123",
        analyzed_at="2026-12-28 18:00 UTC",
        verdict="HIGH_RISK",
        verdict_label="HIGH RISK — LIKELY PHISHING OR SCAM",
        risk_score=92,
        email=ParsedEmail(
            analysis_mode="eml_attachment",
            subject=f"Urgent {xss_payload}",
            from_display="PayPal Support",
            from_address="alerts@evil.test",
            from_domain="evil.test",
            reply_to_address="drop@evil.test",
            reply_to_domain="evil.test",
            auth=AuthResult(spf="fail", dkim="none", dmarc="fail"),
            originating_ip="198.51.100.25",
        ),
        url_analyses=[
            URLAnalysis(
                original_url="https://evil.test/login",
                defanged_original="hxxps://evil[.]test/login",
                final_url="https://evil.test/login",
                defanged_final="hxxps://evil[.]test/login",
                redirect_chain=["https://bit.ly/abc", "https://evil.test/login"],
                defanged_chain=["hxxps://bit[.]ly/abc", "hxxps://evil[.]test/login"],
                status_code=200,
                domain_intel=DomainIntel(
                    domain="evil.test",
                    registered_domain="evil.test",
                    age_days=2,
                    created_at="2026-12-26",
                    lookalike_brand="paypal",
                ),
                openphish_match=True,
                screenshot=ScreenshotResult(
                    url="https://evil.test/login",
                    page_title=f"Fake Login {xss_payload}",
                    has_password_form=True,
                    image_b64=fake_img_b64,
                    mime_type="image/jpeg",
                ),
            )
        ],
        osint=OSINTResult(openphish_match=["https://evil.test/login"]),
        signals=[
            RiskSignal(
                severity="critical",
                category="threat_intel",
                score_delta=85,
                plain_english="This link matches an active phishing website.",
                technical_detail="OpenPhish match: hxxps://evil[.]test/login",
            )
        ],
        ai=AIAnalysis(
            scam_category="phishing",
            social_engineering_score=95,
            bottom_line="Do NOT click this link — it is a fake login page.",
            recommended_actions=["Delete this email.", "Open paypal.com directly."],
            plain_english_reasons=["Brand-new website registered 2 days ago."],
            visual_findings=["Displays a fake login form."],
            used_fallback=False,
        ),
        iocs=IOCSummary(
            defanged_domains=["evil[.]test"],
            defanged_urls=["hxxps://evil[.]test/login"],
            ips=["198.51.100.25"],
        ),
        processing_ms=1450,
    )

    subject, html_body, text_body, json_bytes, inline_images = render_report_emails(report)

    assert "High Risk (92/100)" in subject
    # Both non-IT and IT sections exist
    assert "Recommended actions" in html_body
    assert "Technical forensics" in html_body
    assert "IT &amp; Security" in html_body
    assert "Recommended actions" in text_body
    assert "Technical forensics (IT & Security)" in text_body

    # Defanged URLs only — no raw clickable evil URL
    assert "hxxps://evil[.]test/login" in html_body
    assert "https://evil.test" not in html_body
    assert "https://evil.test" not in text_body

    # XSS properly escaped in HTML
    assert "<script>alert(1)</script>" not in html_body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_body

    # Inline CID image attached & referenced
    assert len(inline_images) == 1
    assert inline_images[0]["cid"] == "preview-1"
    assert "cid:preview-1" in html_body

    # Base64 stripped from attached JSON report
    assert fake_img_b64.encode("ascii") not in json_bytes
