from __future__ import annotations

import hashlib
import hmac
import time

from app.security import (
    check_submitter_authentication,
    defang_domain,
    defang_email,
    defang_url,
    is_loop_or_auto_email,
    is_public_ip,
    validate_url_ssrf,
    verify_webhook_signature,
)


def _sign(body: bytes, ts: str, secret: str) -> str:
    payload = f"{ts}.".encode("utf-8") + body
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def test_webhook_signature_valid() -> None:
    secret = "a" * 64
    body = b"From: alice@example.com\r\nSubject: Hi\r\n\r\nHello"
    now = int(time.time())
    ts = str(now)
    sig = _sign(body, ts, secret)

    ok, reason = verify_webhook_signature(body, ts, sig, secret, max_age_seconds=300, now_ts=now)
    assert ok is True
    assert reason == "ok"


def test_webhook_signature_invalid_and_expired() -> None:
    secret = "b" * 64
    body = b"raw-email-bytes"
    now = 1_800_000_000

    # Wrong signature
    ok, reason = verify_webhook_signature(body, str(now), "sha256=" + "0" * 64, secret, now_ts=now)
    assert ok is False
    assert reason == "signature_mismatch"

    # Tampered body
    sig = _sign(body, str(now), secret)
    ok, reason = verify_webhook_signature(b"tampered", str(now), sig, secret, now_ts=now)
    assert ok is False
    assert reason == "signature_mismatch"

    # Expired timestamp (>300s)
    old_ts = str(now - 301)
    old_sig = _sign(body, old_ts, secret)
    ok, reason = verify_webhook_signature(body, old_ts, old_sig, secret, max_age_seconds=300, now_ts=now)
    assert ok is False
    assert reason == "timestamp_out_of_window"


def test_ssrf_blocks_private_and_non_http() -> None:
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.0.0.1") is False
    assert is_public_ip("192.168.1.5") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("0.0.0.0") is False

    for bad_url in (
        "http://127.0.0.1:8000/admin",
        "http://10.0.0.1/",
        "http://192.168.1.5/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://localhost/health",
    ):
        ok, _, reason = validate_url_ssrf(bad_url)
        assert ok is False, f"Expected SSRF block for {bad_url}, got ok=True"
        assert reason != "ok"


def test_defang_helpers() -> None:
    assert defang_url("https://evil.example.com/login?a=1") == "hxxps://evil[.]example[.]com/login?a=1"
    assert defang_url("http://sub.bad.test/path") == "hxxp://sub[.]bad[.]test/path"
    assert defang_domain("phish.xyz") == "phish[.]xyz"
    assert defang_email("alerts@paypa1.xyz") == "alerts@paypa1[.]xyz"


def test_loop_or_auto_email_guard() -> None:
    assert is_loop_or_auto_email("mailer-daemon@gmail.com", {}) is True
    assert is_loop_or_auto_email("postmaster@example.com", {}) is True
    assert is_loop_or_auto_email("reports@reply.checkyourspam.online", {}) is True
    assert is_loop_or_auto_email("check@checkyourspam.online", {}) is True
    assert is_loop_or_auto_email("user@gmail.com", {"Auto-Submitted": "auto-replied"}) is True
    assert is_loop_or_auto_email("user@gmail.com", {"Precedence": "bulk"}) is True
    assert is_loop_or_auto_email("user@gmail.com", {"Auto-Submitted": "no"}) is False
    assert is_loop_or_auto_email("user@gmail.com", {}) is False


def test_submitter_authentication_backscatter_guard() -> None:
    # Missing auth header allowed (e.g. local test / relay without header)
    ok, reason = check_submitter_authentication({})
    assert ok is True
    assert reason == "no_auth_header"

    # Explicit pass allowed
    ok, reason = check_submitter_authentication(
        {"Authentication-Results": "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass"}
    )
    assert ok is True
    assert reason == "authenticated"

    # Forged sender failing SPF & DMARC without DKIM pass is blocked
    ok, reason = check_submitter_authentication(
        {"Authentication-Results": "mx.cloudflare.net; spf=fail; dkim=fail; dmarc=fail"}
    )
    assert ok is False
    assert reason == "submitter_auth_failed"

    # Softfail without passing DKIM/DMARC is blocked
    ok, reason = check_submitter_authentication(
        {"Authentication-Results": "mx.cloudflare.net; spf=softfail; dkim=none; dmarc=none"}
    )
    assert ok is False
    assert reason == "submitter_auth_failed"

    # Forwarded email with SPF fail but valid DKIM pass is still allowed
    ok, reason = check_submitter_authentication(
        {"Authentication-Results": "mx.cloudflare.net; spf=fail; dkim=pass; dmarc=pass"}
    )
    assert ok is True
    assert reason == "authenticated"
