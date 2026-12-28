from __future__ import annotations

import asyncio

from app.analyzers.url_analyzer import (
    analyze_url,
    detect_display_name_brand_spoof,
    detect_lookalike_brand,
)
from app.models import ExtractedLink


def test_detect_lookalike_brand() -> None:
    assert detect_lookalike_brand("paypa1-verify.xyz", "paypa1-verify.xyz") == "paypal"
    assert detect_lookalike_brand("rnicrosoft-login.com", "rnicrosoft-login.com") == "microsoft"
    assert detect_lookalike_brand("paypal.com.evil.top", "evil.top") == "paypal"
    # Official domains must NOT be flagged
    assert detect_lookalike_brand("www.paypal.com", "paypal.com") is None
    assert detect_lookalike_brand("login.microsoftonline.com", "microsoftonline.com") is None
    assert detect_lookalike_brand("example.org", "example.org") is None


def test_detect_display_name_brand_spoof() -> None:
    assert detect_display_name_brand_spoof("PayPal Security", "random-mailer.xyz") == "paypal"
    assert detect_display_name_brand_spoof("PayPal Security", "paypal.com") is None


def test_analyze_url_offline_flags() -> None:
    puny_link = ExtractedLink(url="https://xn--pple-43d.com/login", source="plain_text")
    res_puny = asyncio.run(analyze_url(puny_link, enable_network=False))
    assert res_puny.domain_intel is not None
    assert res_puny.domain_intel.is_punycode is True
    assert res_puny.defanged_final.startswith("hxxps://")

    cred_link = ExtractedLink(url="https://paypal.com@evil.test/login", source="plain_text")
    res_cred = asyncio.run(analyze_url(cred_link, enable_network=False))
    assert res_cred.has_credentials_in_url is True

    ip_link = ExtractedLink(url="http://203.0.113.10/phish", source="plain_text")
    res_ip = asyncio.run(analyze_url(ip_link, enable_network=False))
    assert res_ip.is_ip_literal is True
