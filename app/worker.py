from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from arq import create_pool, cron
from arq.connections import RedisSettings
import httpx

from app.analyzers.ai_analyst import (
    build_fallback_link_ai_analysis,
    run_ai_analysis,
    run_link_ai_analysis,
)
from app.analyzers.email_parser import parse_email, prioritize_links
from app.analyzers.osint import (
    run_osint_checks,
    sync_openphish_feed,
    sync_urlhaus_feed,
)
from app.analyzers.scoring import (
    build_iocs,
    build_link_iocs,
    compute_link_risk_score,
    compute_risk_score,
    merge_ai_score,
)
from app.analyzers.screenshot_client import capture_screenshot, capture_screenshots
from app.analyzers.url_analyzer import analyze_url
from app.config import get_settings
from app.models import (
    AnalysisReport,
    ExtractedLink,
    LinkCheckReport,
    OSINTResult,
    ParsedEmail,
)
from app.reporting.discord_notifier import (
    collect_system_metrics,
    notify_email_failed,
    notify_email_processed,
    notify_link_processed,
    send_daily_health_summary,
)
from app.reporting.mailer import send_report_email
from app.reporting.renderer import render_report_emails
from app.security import hash_identifier
from app.storage import Storage

settings = get_settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger("email_analyzer.worker")


def _select_screenshot_urls(url_analyses: list[Any], max_count: int) -> list[str]:
    """Choose the highest-value unique landing URLs to screenshot."""
    def priority(ua: Any) -> tuple[int, int]:
        score = 0
        if ua.safe_browsing_threats or ua.openphish_match or ua.urlhaus_match:
            score += 100
        if ua.domain_intel and ua.domain_intel.lookalike_brand:
            score += 60
        if ua.domain_intel and ua.domain_intel.age_days is not None and ua.domain_intel.age_days < 30:
            score += 40
        if ua.anchor_mismatch or ua.has_credentials_in_url or ua.is_ip_literal:
            score += 30
        if ua.source == "qr_code":
            score += 25
        if ua.error:
            score -= 50
        return (-score, 0)

    seen: set[str] = set()
    selected: list[str] = []
    for ua in sorted(url_analyses, key=priority):
        candidate = ua.final_url or ua.original_url
        if not candidate or candidate in seen or ua.error and "blocked" in ua.error:
            continue
        seen.add(candidate)
        selected.append(candidate)
        if len(selected) >= max_count:
            break
    return selected


async def run_analysis_pipeline(
    job_id: str,
    raw_bytes: bytes,
    envelope_from: str,
    storage: Storage | None = None,
    enable_network: bool = True,
    enable_screenshots: bool = True,
    enable_ai: bool = True,
) -> AnalysisReport:
    """Execute the full analysis pipeline for a raw RFC822 email message."""
    start = time.monotonic()
    parsed = parse_email(raw_bytes, envelope_from)

    # Prioritize suspicious/CTA/QR/PDF links and filter footer noise before capping
    capped_links = prioritize_links(parsed.links, settings.max_links_per_email)

    # Analyze URLs concurrently (redirects, RDAP, DNS, TLS, lookalike checks)
    if capped_links:
        url_analyses = list(
            await asyncio.gather(
                *[
                    analyze_url(
                        link,
                        storage=storage,
                        enable_network=enable_network,
                        cache_ttl_seconds=settings.rdap_cache_ttl_seconds,
                        timeout_seconds=settings.http_timeout_seconds,
                        max_hops=settings.max_redirect_hops,
                        tldextract_cache_dir=settings.tldextract_cache_dir,
                    )
                    for link in capped_links
                ]
            )
        )
    else:
        url_analyses = []

    # OSINT checks (local feeds + Google Safe Browsing + AbuseIPDB + optional URLhaus API)
    if enable_network and storage is not None:
        osint = await run_osint_checks(
            parsed=parsed,
            url_analyses=url_analyses,
            storage=storage,
            settings=settings,
        )
    else:
        osint = OSINTResult()

    # Sandboxed screenshots via isolated Playwright renderer
    if enable_network and enable_screenshots and url_analyses:
        target_urls = _select_screenshot_urls(
            url_analyses, max_count=settings.max_screenshots_per_email
        )
        if target_urls:
            shots = await capture_screenshots(
                urls=target_urls,
                renderer_url=settings.renderer_url,
                renderer_token=settings.renderer_token,
                timeout_seconds=settings.renderer_timeout_seconds,
            )
            shot_map = {s.url: s for s in shots}
            for ua in url_analyses:
                key = ua.final_url or ua.original_url
                if key in shot_map:
                    ua.screenshot = shot_map[key]

    # Deterministic scoring
    risk_score, verdict, verdict_label, signals, has_confirmed_ti = compute_risk_score(
        parsed=parsed,
        url_analyses=url_analyses,
        osint=osint,
    )

    # Multimodal AI analysis (Gemini 3.8 Flash) with deterministic fallback
    if enable_ai:
        ai_result = await run_ai_analysis(
            parsed=parsed,
            url_analyses=url_analyses,
            osint=osint,
            signals=signals,
            base_score=risk_score,
            verdict=verdict,
            settings=settings,
        )
    else:
        from app.analyzers.ai_analyst import build_fallback_ai_analysis

        ai_result = build_fallback_ai_analysis(
            parsed=parsed,
            url_analyses=url_analyses,
            signals=signals,
            verdict=verdict,
        )

    final_score, final_verdict, final_label, merged_signals = merge_ai_score(
        base_score=risk_score,
        signals=signals,
        ai_analysis=ai_result,
        has_confirmed_threat_intel=has_confirmed_ti,
    )

    iocs = build_iocs(parsed=parsed, url_analyses=url_analyses, osint=osint)
    processing_ms = int((time.monotonic() - start) * 1000)

    return AnalysisReport(
        job_id=job_id,
        analyzed_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        verdict=final_verdict,
        verdict_label=final_label,
        risk_score=final_score,
        email=parsed,
        url_analyses=url_analyses,
        osint=osint,
        signals=merged_signals,
        ai=ai_result,
        iocs=iocs,
        processing_ms=processing_ms,
    )


async def analyze_email(
    ctx: dict[str, Any],
    job_id: str,
    envelope_from: str,
    envelope_to: str,
    spool_path: str,
    outer_message_id: str = "",
) -> dict[str, Any]:
    storage: Storage = ctx["storage"]
    sender_hash = hash_identifier(envelope_from)
    spool_file = Path(spool_path)

    try:
        if not spool_file.exists():
            logger.error("Spool file missing for job=%s path=%s", job_id, spool_path)
            await storage.log_job(job_id=job_id, sender_hash=sender_hash, status="missing_spool")
            return {"status": "error", "reason": "missing_spool"}

        raw_bytes = spool_file.read_bytes()
        report = await run_analysis_pipeline(
            job_id=job_id,
            raw_bytes=raw_bytes,
            envelope_from=envelope_from,
            storage=storage,
            enable_network=True,
            enable_screenshots=True,
            enable_ai=True,
        )

        subject, html_body, text_body, json_bytes, inline_images = render_report_emails(report)
        await send_report_email(
            to_address=envelope_from,
            subject=subject,
            html_body=html_body,
            text_body=text_body,
            json_report_bytes=json_bytes,
            inline_images=inline_images,
            settings=settings,
            in_reply_to=outer_message_id,
        )

        await storage.log_job(
            job_id=job_id,
            sender_hash=sender_hash,
            status="completed",
            verdict=report.verdict,
            risk_score=report.risk_score,
            processing_ms=report.processing_ms,
        )
        daily_count = await storage.get_daily_global_count()
        await notify_email_processed(
            report=report,
            sender_hash=sender_hash,
            daily_count=daily_count,
            max_global=settings.max_emails_global_per_day,
            settings=settings,
        )
        logger.info(
            "Completed job=%s verdict=%s score=%d ms=%d",
            job_id,
            report.verdict,
            report.risk_score,
            report.processing_ms,
        )
        return {
            "status": "completed",
            "verdict": report.verdict,
            "risk_score": report.risk_score,
        }
    except Exception as exc:
        logger.exception("Failed processing job=%s", job_id)
        await storage.log_job(job_id=job_id, sender_hash=sender_hash, status="failed")
        await notify_email_failed(
            job_id=job_id,
            sender_hash=sender_hash,
            error_type=type(exc).__name__,
            settings=settings,
        )
        raise
    finally:
        # Always purge raw submitted email from disk after processing
        try:
            spool_file.unlink(missing_ok=True)
        except Exception:
            logger.warning("Could not delete spool file %s", spool_file)


async def sync_threat_feeds(ctx: dict[str, Any]) -> dict[str, int]:
    storage: Storage = ctx["storage"]
    openphish_count = await sync_openphish_feed(storage)
    urlhaus_count = await sync_urlhaus_feed(storage, auth_key=settings.urlhaus_auth_key)
    logger.info("Synced feeds: openphish=%d urlhaus=%d", openphish_count, urlhaus_count)
    return {"openphish": openphish_count, "urlhaus": urlhaus_count}


async def cleanup_job(ctx: dict[str, Any]) -> dict[str, int]:
    storage: Storage = ctx["storage"]
    deleted_cache = await storage.cleanup_expired()

    removed_spool = 0
    cutoff = time.time() - (settings.retention_hours * 3600)
    if settings.spool_dir.exists():
        for entry in settings.spool_dir.glob("*.eml"):
            try:
                if entry.stat().st_mtime < cutoff:
                    entry.unlink(missing_ok=True)
                    removed_spool += 1
            except Exception:
                continue

    logger.info("Cleanup complete: cache_deleted=%d spool_removed=%d", deleted_cache, removed_spool)
    return {"cache_deleted": deleted_cache, "spool_removed": removed_spool}


async def daily_health_summary_job(ctx: dict[str, Any]) -> dict[str, Any]:
    """Probe internal services, gather anonymized 24h metrics, and send Discord summary."""
    storage: Storage = ctx["storage"]
    services = {"api": False, "renderer": False, "redis": False}

    async with httpx.AsyncClient(timeout=3.0) as client:
        try:
            r = await client.get(f"{settings.api_internal_url.rstrip('/')}/health")
            services["api"] = r.status_code == 200
        except Exception:
            services["api"] = False

        try:
            r = await client.get(f"{settings.renderer_url.rstrip('/')}/health")
            services["renderer"] = r.status_code == 200
        except Exception:
            services["renderer"] = False

    redis_conn = ctx.get("redis")
    owns_redis = False
    try:
        if redis_conn is None:
            redis_conn = await create_pool(RedisSettings.from_dsn(settings.redis_url))
            owns_redis = True
        services["redis"] = bool(await redis_conn.ping())
    except Exception:
        services["redis"] = False
    finally:
        if owns_redis and redis_conn is not None:
            await redis_conn.close()

    health_data = {
        "services": services,
        "daily": await storage.get_daily_summary_stats(hours=24),
        "totals": await storage.get_public_stats(),
        "daily_count": await storage.get_daily_global_count(),
        "max_global": settings.max_emails_global_per_day,
        "link_daily_count": await storage.get_daily_link_global_count(),
        "link_max_global": settings.link_check_max_global_per_day,
        "urlhaus_configured": bool(settings.urlhaus_auth_key.strip()),
        "metrics": collect_system_metrics(
            data_dir=settings.data_dir,
            db_path=settings.db_path,
            spool_dir=settings.spool_dir,
        ),
    }

    sent = await send_daily_health_summary(health_data, settings)
    logger.info("Daily health summary sent=%s services=%s", sent, services)
    return {"sent": sent, "services": services}


async def on_startup(ctx: dict[str, Any]) -> None:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.spool_dir.mkdir(parents=True, exist_ok=True)
    settings.tldextract_cache_dir.mkdir(parents=True, exist_ok=True)

    storage = Storage(settings.db_path)
    await storage.init()
    ctx["storage"] = storage

    # Best-effort initial threat feed sync on startup
    try:
        await sync_threat_feeds(ctx)
    except Exception:
        logger.warning("Initial threat feed sync failed; will retry on schedule.")


async def on_shutdown(ctx: dict[str, Any]) -> None:
    storage: Storage | None = ctx.get("storage")
    if storage is not None:
        await storage.close()


def _build_virustotal_url(ua: Any) -> str:
    di = ua.domain_intel
    host = (di.domain if di and di.domain else "").strip().lower()
    if not host:
        return ""
    if ua.is_ip_literal:
        return f"https://www.virustotal.com/gui/ip-address/{host}"
    target = (di.registered_domain or host) if di else host
    return f"https://www.virustotal.com/gui/domain/{target}"


async def run_link_analysis_pipeline(
    job_id: str,
    url: str,
    storage: Storage | None = None,
    enable_network: bool = True,
    enable_screenshots: bool = True,
    enable_ai: bool = True,
    on_stage: Callable[[str, str], Awaitable[None]] | None = None,
) -> LinkCheckReport:
    """Execute the standalone web link analysis pipeline."""
    start = time.monotonic()

    if on_stage is not None:
        await on_stage("unwrapping", "Unwrapping redirects & checking domain...")

    ua = await analyze_url(
        ExtractedLink(url=url, source="plain_text"),
        storage=storage,
        enable_network=enable_network,
        cache_ttl_seconds=settings.rdap_cache_ttl_seconds,
        timeout_seconds=settings.http_timeout_seconds,
        max_hops=settings.max_redirect_hops,
        tldextract_cache_dir=settings.tldextract_cache_dir,
    )

    if on_stage is not None:
        await on_stage("osint", "Checking threat intelligence feeds...")

    if enable_network and storage is not None:
        osint = await run_osint_checks(
            parsed=ParsedEmail(),
            url_analyses=[ua],
            storage=storage,
            settings=settings,
        )
    else:
        osint = OSINTResult()

    ssrf_blocked = bool(ua.error and "ssrf_blocked" in ua.error)
    if enable_network and enable_screenshots and not ssrf_blocked:
        if on_stage is not None:
            await on_stage("rendering", "Capturing private sandboxed screenshot...")
        target = ua.final_url or ua.original_url
        if target:
            ua.screenshot = await capture_screenshot(
                url=target,
                renderer_url=settings.renderer_url,
                renderer_token=settings.renderer_token,
                timeout_seconds=settings.renderer_timeout_seconds,
            )

    risk_score, verdict, verdict_label, signals, has_confirmed_ti = compute_link_risk_score(
        ua=ua,
        osint=osint,
    )

    if enable_ai:
        if on_stage is not None:
            await on_stage("ai", "Running AI visual & risk analysis...")
        ai_result = await run_link_ai_analysis(
            ua=ua,
            osint=osint,
            signals=signals,
            base_score=risk_score,
            verdict=verdict,
            settings=settings,
        )
    else:
        ai_result = build_fallback_link_ai_analysis(ua=ua, signals=signals, verdict=verdict)

    final_score, final_verdict, final_label, merged_signals = merge_ai_score(
        base_score=risk_score,
        signals=signals,
        ai_analysis=ai_result,
        has_confirmed_threat_intel=has_confirmed_ti,
        subject_noun="websites",
    )

    iocs = build_link_iocs(ua=ua, osint=osint)
    processing_ms = int((time.monotonic() - start) * 1000)

    return LinkCheckReport(
        job_id=job_id,
        analyzed_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        verdict=final_verdict,
        verdict_label=final_label,
        risk_score=final_score,
        url_analysis=ua,
        osint=osint,
        signals=merged_signals,
        ai=ai_result,
        iocs=iocs,
        virustotal_url=_build_virustotal_url(ua),
        cached=False,
        processing_ms=processing_ms,
    )


async def analyze_link(
    ctx: dict[str, Any],
    job_id: str,
    url: str,
    ip_hash: str,
) -> dict[str, Any]:
    """ARQ background job for standalone web link checks."""
    storage: Storage = ctx["storage"]
    redis_conn = ctx.get("redis")

    async def _set_job_state(payload: dict[str, Any]) -> None:
        if redis_conn is None:
            return
        await redis_conn.set(
            f"linkjob:{job_id}",
            json.dumps(payload),
            ex=settings.link_check_result_ttl_seconds,
        )

    async def _on_stage(stage: str, label: str) -> None:
        await _set_job_state(
            {
                "status": "running",
                "stage": stage,
                "stage_label": label,
            }
        )

    try:
        report = await run_link_analysis_pipeline(
            job_id=job_id,
            url=url,
            storage=storage,
            enable_network=True,
            enable_screenshots=True,
            enable_ai=True,
            on_stage=_on_stage,
        )
        report_dict = report.model_dump()

        await _set_job_state(
            {
                "status": "completed",
                "stage": "completed",
                "stage_label": "Analysis complete",
                "report": report_dict,
            }
        )

        # Cache clean/completed results for 30 min (avoid caching transient network errors)
        ua_err = (report.url_analysis.error or "").lower()
        shot_err = (report.url_analysis.screenshot.error or "").lower() if report.url_analysis.screenshot else ""
        is_transient = any(tok in ua_err for tok in ("timeout", "connect")) or any(
            tok in shot_err for tok in ("timeout", "renderer_http_5")
        )
        if redis_conn is not None and not is_transient:
            cache_key = f"linkcache:{hash_identifier(url)}"
            await redis_conn.set(
                cache_key,
                json.dumps(report_dict),
                ex=settings.link_check_cache_ttl_seconds,
            )

        await storage.log_link_job(
            job_id=job_id,
            ip_hash=ip_hash,
            status="completed",
            verdict=report.verdict,
            risk_score=report.risk_score,
            processing_ms=report.processing_ms,
        )
        daily_link_count = await storage.get_daily_link_global_count()
        await notify_link_processed(
            report=report,
            ip_hash=ip_hash,
            daily_count=daily_link_count,
            max_global=settings.link_check_max_global_per_day,
            settings=settings,
        )
        logger.info(
            "Completed link job=%s verdict=%s score=%d ms=%d",
            job_id,
            report.verdict,
            report.risk_score,
            report.processing_ms,
        )
        return {
            "status": "completed",
            "verdict": report.verdict,
            "risk_score": report.risk_score,
        }
    except Exception:
        logger.exception("Failed processing link job=%s", job_id)
        await _set_job_state(
            {
                "status": "failed",
                "stage": "failed",
                "stage_label": "Analysis failed",
                "error": "Analysis failed — please try again.",
            }
        )
        await storage.log_link_job(job_id=job_id, ip_hash=ip_hash, status="failed")
        raise


class WorkerSettings:
    functions = [analyze_email, analyze_link, sync_threat_feeds, cleanup_job, daily_health_summary_job]
    cron_jobs = [
        cron(sync_threat_feeds, hour={0, 6, 12, 18}, minute=15),
        cron(cleanup_job, minute=30),
        cron(daily_health_summary_job, hour={settings.discord_summary_hour_utc}, minute=0),
    ]
    on_startup = on_startup
    on_shutdown = on_shutdown
    redis_settings = RedisSettings.from_dsn(settings.redis_url)
    max_jobs = 4
    job_timeout = 120
    keep_result = 300
