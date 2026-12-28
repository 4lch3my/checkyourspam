from __future__ import annotations

from app.analyzers.scoring import compute_risk_score, merge_ai_score
from app.models import (
    AIAnalysis,
    AuthResult,
    DomainIntel,
    OSINTResult,
    ParsedEmail,
    ScreenshotResult,
    URLAnalysis,
)


def test_clean_email_is_likely_safe() -> None:
    parsed = ParsedEmail(
        analysis_mode="eml_attachment",
        from_display="Alice",
        from_address="alice@example.org",
        from_domain="example.org",
        auth=AuthResult(spf="pass", dkim="pass", dmarc="pass"),
    )
    score, verdict, _, signals, has_ti = compute_risk_score(parsed, [], OSINTResult())
    assert score == 0
    assert verdict == "LIKELY_SAFE"
    assert has_ti is False
    assert signals == []


def test_suspicious_email_scoring() -> None:
    parsed = ParsedEmail(
        analysis_mode="eml_attachment",
        from_display="Billing",
        from_address="billing@newshop.xyz",
        from_domain="newshop.xyz",
        reply_to_domain="other.top",
        auth=AuthResult(spf="fail", dkim="none", dmarc="none"),
    )
    ua = URLAnalysis(
        original_url="https://newshop.xyz/invoice",
        defanged_original="hxxps://newshop[.]xyz/invoice",
        final_url="https://newshop.xyz/invoice",
        defanged_final="hxxps://newshop[.]xyz/invoice",
        domain_intel=DomainIntel(domain="newshop.xyz", registered_domain="newshop.xyz", age_days=20),
    )
    score, verdict, _, _, _ = compute_risk_score(parsed, [ua], OSINTResult())
    assert 26 <= score < 60
    assert verdict == "SUSPICIOUS"


def test_confirmed_threat_intel_floor_cannot_be_lowered() -> None:
    parsed = ParsedEmail(analysis_mode="direct", from_address="x@evil.test", from_domain="evil.test")
    ua = URLAnalysis(
        original_url="https://evil.test/login",
        defanged_original="hxxps://evil[.]test/login",
        final_url="https://evil.test/login",
        defanged_final="hxxps://evil[.]test/login",
        safe_browsing_threats=["SOCIAL_ENGINEERING"],
        domain_intel=DomainIntel(domain="evil.test", registered_domain="evil.test", age_days=2),
        screenshot=ScreenshotResult(url="https://evil.test/login", has_password_form=True),
    )
    base_score, verdict, _, signals, has_ti = compute_risk_score(parsed, [ua], OSINTResult())
    assert has_ti is True
    assert base_score >= 80
    assert verdict == "HIGH_RISK"

    # Even if AI claims social_engineering_score=0, confirmed TI keeps score >= 80
    low_ai = AIAnalysis(
        scam_category="legitimate",
        social_engineering_score=0,
        bottom_line="Test",
        used_fallback=False,
    )
    final_score, final_verdict, _, _ = merge_ai_score(base_score, signals, low_ai, has_ti)
    assert final_score >= 80
    assert final_verdict == "HIGH_RISK"


def test_linkless_scam_and_form_exfil_signals() -> None:
    parsed = ParsedEmail(
        analysis_mode="direct",
        from_display="IT Helpdesk",
        from_address="helpdesk123@gmail.com",
        from_domain="gmail.com",
        subject="Urgent invoice callback",
        body_text="Call 1-800-555-0199 regarding your invoice.",
        phone_numbers=["1-800-555-0199"],
        crypto_addresses=["bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"],
        unicode_anomalies=["Mixed-script homoglyph characters inside word(s): Pаypal"],
        free_webmail_impersonation="helpdesk",
    )
    ua = URLAnalysis(
        original_url="https://compromised.example/form",
        defanged_original="hxxps://compromised[.]example/form",
        final_url="https://compromised.example/form",
        defanged_final="hxxps://compromised[.]example/form",
        screenshot=ScreenshotResult(
            url="https://compromised.example/form",
            has_password_form=True,
            cross_domain_form_action=True,
            form_action_domains=["collector.evil.top"],
            exfil_endpoint_detected=True,
        ),
    )
    score, verdict, _, signals, _ = compute_risk_score(parsed, [ua], OSINTResult())
    cats = {s.category for s in signals}
    assert "unicode_obfuscation" in cats
    assert "crypto_wallet" in cats
    assert "free_webmail_impersonation" in cats
    assert "callback_phone" in cats
    assert "form_exfiltration" in cats
    assert score >= 60
    assert verdict == "HIGH_RISK"
