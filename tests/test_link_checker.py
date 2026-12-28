from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app.analyzers.ai_analyst import build_fallback_link_ai_analysis
from app.analyzers.scoring import (
    build_link_iocs,
    compute_link_risk_score,
    merge_ai_score,
)
from app.main import app
from app.models import (
    AbuseIPScore,
    DomainIntel,
    LinkCheckReport,
    OSINTResult,
    ScreenshotResult,
    URLAnalysis,
)
from app.reporting.discord_notifier import build_link_processed_embed
from app.storage import Storage


def _make_ua(**overrides: object) -> URLAnalysis:
    base = dict(
        original_url="https://example.com",
        defanged_original="hxxps://example[.]com",
        final_url="https://example.com",
        defanged_final="hxxps://example[.]com",
        redirect_chain=["https://example.com"],
        defanged_chain=["hxxps://example[.]com"],
        status_code=200,
        domain_intel=DomainIntel(
            domain="example.com",
            registered_domain="example.com",
            age_days=5000,
            has_mx=True,
            has_spf=True,
            has_dmarc=True,
            resolved_ips=["93.184.216.34"],
            tls_issuer="DigiCert Inc",
            tls_age_days=120,
        ),
    )
    base.update(overrides)
    return URLAnalysis(**base)


def test_compute_link_risk_score_clean_https() -> None:
    ua = _make_ua()
    score, verdict, _label, signals, has_ti = compute_link_risk_score(ua, OSINTResult())
    assert score == 0
    assert verdict == "LIKELY_SAFE"
    assert has_ti is False
    assert signals == []


def test_compute_link_risk_score_high_risk_lookalike_and_password_form() -> None:
    ua = _make_ua(
        original_url="https://paypa1-secure.xyz/login",
        defanged_original="hxxps://paypa1-secure[.]xyz/login",
        final_url="https://paypa1-secure.xyz/login",
        defanged_final="hxxps://paypa1-secure[.]xyz/login",
        domain_intel=DomainIntel(
            domain="paypa1-secure.xyz",
            registered_domain="paypa1-secure.xyz",
            lookalike_brand="paypal",
            age_days=3,
            created_at="2026-12-25",
            resolved_ips=["198.51.100.10"],
        ),
        screenshot=ScreenshotResult(
            url="https://paypa1-secure.xyz/login",
            has_password_form=True,
            exfil_endpoint_detected=True,
        ),
    )
    score, verdict, _label, signals, has_ti = compute_link_risk_score(ua, OSINTResult())
    assert verdict == "HIGH_RISK"
    assert score == 100
    assert has_ti is False
    categories = {s.category for s in signals}
    assert {"lookalike_domain", "domain_age", "credential_form", "form_exfiltration"} <= categories


def test_compute_link_risk_score_confirmed_threat_intel_floor() -> None:
    ua = _make_ua(safe_browsing_threats=["SOCIAL_ENGINEERING"])
    score, verdict, _label, _signals, has_ti = compute_link_risk_score(ua, OSINTResult())
    assert has_ti is True
    assert score >= 80
    assert verdict == "HIGH_RISK"


def test_compute_link_risk_score_http_tls_and_redirects() -> None:
    ua_http = _make_ua(
        final_url="http://example.com",
        defanged_final="hxxp://example[.]com",
        redirect_chain=[
            "https://a.test",
            "https://b.test",
            "https://c.test",
            "http://example.com",
        ],
    )
    score, verdict, _label, signals, _ = compute_link_risk_score(ua_http, OSINTResult())
    cats = {s.category for s in signals}
    assert "transport" in cats
    assert "redirects" in cats
    assert score == 20
    assert verdict == "LIKELY_SAFE"

    ua_tls = _make_ua(
        domain_intel=DomainIntel(
            domain="expired.example",
            registered_domain="expired.example",
            age_days=400,
            tls_error="CERTIFICATE_VERIFY_FAILED",
        )
    )
    score2, _v2, _l2, sigs2, _ = compute_link_risk_score(ua_tls, OSINTResult())
    assert score2 == 20
    assert any(s.category == "tls_error" for s in sigs2)


def test_fallback_link_ai_and_iocs_and_discord_zero_pii() -> None:
    ua = _make_ua(
        original_url="https://secret-token-site.test/reset?token=supersecret",
        defanged_original="hxxps://secret-token-site[.]test/reset?token=supersecret",
        final_url="https://secret-token-site.test/reset?token=supersecret",
        defanged_final="hxxps://secret-token-site[.]test/reset?token=supersecret",
    )
    osint = OSINTResult(
        abuseipdb_scores={
            "93.184.216.34": AbuseIPScore(ip="93.184.216.34", abuse_confidence_score=0)
        }
    )
    ai = build_fallback_link_ai_analysis(ua, [], "LIKELY_SAFE")
    combined_text = (ai.bottom_line + " " + " ".join(ai.recommended_actions)).lower()
    assert ".eml" not in combined_text
    assert "forward" not in combined_text
    assert ai.used_fallback is True

    final_score, final_verdict, _label, _sigs = merge_ai_score(
        base_score=10,
        signals=[],
        ai_analysis=ai,
        has_confirmed_threat_intel=False,
        subject_noun="websites",
    )
    assert final_score == 10
    assert final_verdict == "LIKELY_SAFE"

    iocs = build_link_iocs(ua, osint)
    assert "hxxps://secret-token-site[.]test/reset?token=supersecret" in iocs.defanged_urls
    assert "93.184.216.34" in iocs.ips

    report = LinkCheckReport(
        job_id="abcdef1234567890",
        analyzed_at="2026-12-28 22:00 UTC",
        verdict="LIKELY_SAFE",
        verdict_label="Low risk",
        risk_score=10,
        url_analysis=ua,
        ai=ai,
        iocs=iocs,
        processing_ms=1500,
    )
    embed = build_link_processed_embed(report, ip_hash="deadbeef00112233", daily_count=3, max_global=250)
    rendered = json.dumps(embed)
    assert "supersecret" not in rendered
    assert "secret-token-site" not in rendered
    assert "ip:deadbeef" in rendered
    assert "3 / 250" in rendered


async def test_storage_link_quota_and_audit_isolation(tmp_path: Path) -> None:
    storage = Storage(tmp_path / "iso.db")
    await storage.init()
    try:
        allowed_link, reason = await storage.check_and_increment_link_quota("ip1", max_per_ip=2, max_global=5)
        assert allowed_link is True and reason == "ok"
        assert await storage.get_daily_link_global_count() == 1
        assert await storage.get_daily_global_count() == 0

        await storage.check_and_increment_link_quota("ip1", max_per_ip=2, max_global=5)
        blocked, reason = await storage.check_and_increment_link_quota("ip1", max_per_ip=2, max_global=5)
        assert blocked is False
        assert reason == "link_ip_daily_quota_exceeded"

        await storage.log_link_job(
            job_id="linkjob1",
            ip_hash="ip1",
            status="completed",
            verdict="HIGH_RISK",
            risk_score=90,
            processing_ms=1000,
        )
        # Email public stats must remain completely unaffected
        assert (await storage.get_public_stats())["total_analyzed"] == 0
        link_public = await storage.get_link_public_stats()
        assert link_public == {
            "total_analyzed": 1,
            "high_risk": 1,
            "suspicious": 0,
            "likely_safe": 0,
        }
        link_summary = await storage.get_daily_link_summary_stats(hours=24)
        assert link_summary["completed"] == 1
        assert link_summary["high_risk"] == 1
    finally:
        await storage.close()


class _FakeRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.enqueued: list[tuple] = []

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def set(self, key: str, value: str, ex: int | None = None) -> None:
        self.store[key] = value

    async def enqueue_job(self, *args, **kwargs) -> None:
        self.enqueued.append((args, kwargs))

    async def close(self) -> None:
        pass


async def test_api_link_check_cors_ssrf_config_and_turnstile(tmp_path: Path) -> None:
    fake_redis = _FakeRedis()
    storage = Storage(tmp_path / "api.db")
    await storage.init()

    with patch("app.main.create_pool", new=AsyncMock(return_value=fake_redis)):
        with TestClient(app) as client:
            app.state.storage = storage
            app.state.redis = fake_redis

            cfg = client.get(
                "/api/link-check/config",
                headers={"Origin": "https://checkyourspam.online"},
            )
            assert cfg.status_code == 200
            assert cfg.headers.get("access-control-allow-origin") == "https://checkyourspam.online"
            assert cfg.json()["enabled"] is True

            stats_resp = client.get(
                "/api/link-check/stats",
                headers={"Origin": "https://checkyourspam.online"},
            )
            assert stats_resp.status_code == 200
            assert stats_resp.headers.get("access-control-allow-origin") == "https://checkyourspam.online"
            assert set(stats_resp.json().keys()) == {
                "total_analyzed",
                "high_risk",
                "suspicious",
                "likely_safe",
            }

            # SSRF private IP blocked with HTTP 400
            ssrf = client.post(
                "/api/link-check",
                json={"url": "http://127.0.0.1/admin"},
                headers={"Origin": "https://checkyourspam.online"},
            )
            assert ssrf.status_code == 400
            assert "cannot be scanned" in ssrf.json()["error"].lower()

            # Invalid job_id format rejected
            bad_id = client.get("/api/link-check/not-a-valid-id")
            assert bad_id.status_code == 400

            # Valid public URL queues a job when Turnstile is disabled
            with (
                patch("app.main._turnstile_is_enabled", return_value=False),
                patch("app.main.validate_url_ssrf", return_value=(True, ["93.184.216.34"], "ok")),
            ):
                queued = client.post(
                    "/api/link-check",
                    json={"url": "example.com"},
                    headers={"Origin": "https://checkyourspam.online"},
                )
            assert queued.status_code == 202
            job_id = queued.json()["job_id"]
            assert len(fake_redis.enqueued) == 1

            status_resp = client.get(f"/api/link-check/{job_id}")
            assert status_resp.status_code == 200
            assert status_resp.json()["status"] == "queued"

            # Turnstile rejection when enabled
            with (
                patch("app.main._turnstile_is_enabled", return_value=True),
                patch("app.main._verify_turnstile", new=AsyncMock(return_value=False)),
                patch("app.main.validate_url_ssrf", return_value=(True, ["93.184.216.34"], "ok")),
            ):
                blocked = client.post(
                    "/api/link-check",
                    json={"url": "https://example.com", "turnstile_token": "bad"},
                )
                assert blocked.status_code == 403

    await storage.close()
