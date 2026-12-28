from __future__ import annotations

from pathlib import Path

from app.analyzers.osint import parse_urlhaus_csv, sync_urlhaus_feed
from app.config import Settings
from app.models import (
    AIAnalysis,
    AnalysisReport,
    ParsedEmail,
    ScreenshotResult,
    URLAnalysis,
)
from app.reporting.discord_notifier import (
    build_daily_health_embed,
    build_email_processed_embed,
    build_quota_alert_embed,
    notify_email_processed,
)
from app.storage import Storage


def _sample_report() -> AnalysisReport:
    return AnalysisReport(
        job_id="12345678abcdef99",
        analyzed_at="2026-12-28 21:00 UTC",
        verdict="HIGH_RISK",
        verdict_label="High Risk",
        risk_score=91,
        email=ParsedEmail(
            analysis_mode="eml_attachment",
            submitter_email="secret-user@private.example",
            subject="Super secret bank invoice",
            from_address="scammer@evil-domain.test",
            body_text="Do not leak this body text to Discord.",
        ),
        url_analyses=[
            URLAnalysis(
                original_url="https://evil-phish.test/login",
                defanged_original="hxxps://evil-phish[.]test/login",
                final_url="https://evil-phish.test/login",
                defanged_final="hxxps://evil-phish[.]test/login",
                screenshot=ScreenshotResult(
                    url="https://evil-phish.test/login",
                    image_b64="ZmFrZQ==",
                ),
            )
        ],
        ai=AIAnalysis(scam_category="phishing", used_fallback=False),
        processing_ms=4200,
    )


def test_build_email_processed_embed_has_zero_pii() -> None:
    report = _sample_report()
    embed = build_email_processed_embed(
        report=report,
        sender_hash="aabbccddeeff001122",
        daily_count=12,
        max_global=90,
    )
    rendered = str(embed)

    assert "secret-user@private.example" not in rendered
    assert "Super secret bank invoice" not in rendered
    assert "scammer@evil-domain.test" not in rendered
    assert "evil-phish.test" not in rendered
    assert "Do not leak" not in rendered

    assert "High Risk (91/100)" in embed["title"]
    assert "phishing" in embed["title"]
    assert "12345678" in rendered
    assert "hash:aabbccdd" in rendered
    assert "12 / 90" in rendered


async def test_notify_email_processed_noop_without_webhook() -> None:
    settings = Settings(discord_webhook_url="")
    sent = await notify_email_processed(
        report=_sample_report(),
        sender_hash="aabbccddeeff",
        daily_count=1,
        max_global=90,
        settings=settings,
    )
    assert sent is False


def test_build_quota_alert_embeds() -> None:
    warn = build_quota_alert_embed("global_warning", 72, 90)
    assert "72 / 90" in warn["title"]
    assert "80%" in warn["title"]
    assert warn["color"] == 0xD97706

    limit = build_quota_alert_embed("global_limit", 90, 90)
    assert "Reached" in limit["title"]
    assert limit["color"] == 0xDC2626

    sender = build_quota_alert_embed("sender_limit", 5, 5, sender_hash="deadbeef1234")
    assert "hash:deadbeef" in str(sender)
    assert sender["color"] == 0xF59E0B


def test_build_daily_health_embed_colors() -> None:
    base = {
        "services": {"api": True, "renderer": True, "redis": True},
        "daily": {
            "total_jobs": 10,
            "completed": 10,
            "failed": 0,
            "high_risk": 2,
            "suspicious": 3,
            "likely_safe": 5,
            "unique_senders": 4,
            "avg_processing_ms": 5100,
            "feeds": {"openphish": {"count": 500}, "urlhaus": {"count": 1200}},
        },
        "totals": {"total_analyzed": 40, "high_risk": 8, "suspicious": 12, "likely_safe": 20},
        "daily_count": 10,
        "max_global": 90,
        "metrics": {
            "disk_used_gb": 10.0,
            "disk_total_gb": 50.0,
            "disk_used_pct": 20.0,
            "ram_used_mb": 1200,
            "ram_total_mb": 8000,
            "ram_used_pct": 15.0,
            "load_1m": 0.25,
            "db_size_mb": 1.2,
            "pending_spool_files": 0,
        },
    }
    healthy = build_daily_health_embed(base)
    assert "Healthy" in healthy["title"]
    assert healthy["color"] == 0x16A34A

    degraded = {**base, "services": {"api": True, "renderer": False, "redis": True}}
    down_embed = build_daily_health_embed(degraded)
    assert "Degraded" in down_embed["title"]
    assert down_embed["color"] == 0xDC2626


async def test_storage_daily_helpers_and_alert_dedup(tmp_path: Path) -> None:
    storage = Storage(tmp_path / "test.db")
    await storage.init()
    try:
        assert await storage.get_daily_global_count() == 0

        allowed, _ = await storage.check_and_increment_quota("hash1", max_per_sender=5, max_global=90)
        assert allowed is True
        assert await storage.get_daily_global_count() == 1

        # Deduplication: first call returns True, second returns False
        assert await storage.mark_alert_sent_once("discord:quota:global:warn:test", ttl_seconds=60) is True
        assert await storage.mark_alert_sent_once("discord:quota:global:warn:test", ttl_seconds=60) is False

        await storage.log_job("j1", "hash1", "completed", verdict="HIGH_RISK", risk_score=88, processing_ms=4000)
        await storage.log_job("j2", "hash2", "failed")
        await storage.replace_feed("openphish", [("https://bad.test", "bad.test")])

        summary = await storage.get_daily_summary_stats(hours=24)
        assert summary["total_jobs"] == 2
        assert summary["completed"] == 1
        assert summary["failed"] == 1
        assert summary["high_risk"] == 1
        assert summary["unique_senders"] == 2
        assert summary["avg_processing_ms"] == 4000
        assert summary["feeds"]["openphish"]["count"] == 1
    finally:
        await storage.close()


def test_parse_urlhaus_csv() -> None:
    sample = "\n".join(
        [
            "# abuse.ch URLhaus CSV",
            "# id,dateadded,url,url_status",
            '"101","2026-12-28 12:00:00","https://malware.test/drop.exe","online"',
            '"102","2026-12-28 12:01:00","https://malware.test/drop.exe/","online"',
            '"103","2026-12-28 12:02:00","http://bad2.test/a","offline"',
            "not-a-valid-row",
        ]
    )
    entries = parse_urlhaus_csv(sample)
    assert entries == [
        ("https://malware.test/drop.exe", "malware.test"),
        ("http://bad2.test/a", "bad2.test"),
    ]


async def test_sync_urlhaus_feed_skips_without_auth_key(tmp_path: Path) -> None:
    storage = Storage(tmp_path / "uh.db")
    await storage.init()
    try:
        assert await sync_urlhaus_feed(storage, auth_key="") == 0
    finally:
        await storage.close()


def test_daily_health_embed_shows_needs_auth_key() -> None:
    embed = build_daily_health_embed(
        {
            "services": {"api": True, "renderer": True, "redis": True},
            "daily": {"feeds": {"openphish": {"count": 219}}},
            "totals": {},
            "daily_count": 0,
            "max_global": 90,
            "urlhaus_configured": False,
            "metrics": {},
        }
    )
    assert "needs Auth-Key" in str(embed)
