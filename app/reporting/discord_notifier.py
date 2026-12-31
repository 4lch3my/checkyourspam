from __future__ import annotations

import logging
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from app.config import Settings
from app.models import AnalysisReport, LinkCheckReport

logger = logging.getLogger("email_analyzer.discord")

_COLOR_RED = 0xDC2626
_COLOR_AMBER = 0xD97706
_COLOR_GOLD = 0xF59E0B
_COLOR_GREEN = 0x16A34A

_VERDICT_COLORS = {
    "HIGH_RISK": _COLOR_RED,
    "SUSPICIOUS": _COLOR_AMBER,
    "LIKELY_SAFE": _COLOR_GREEN,
}

_VERDICT_TITLES = {
    "HIGH_RISK": "High Risk",
    "SUSPICIOUS": "Caution",
    "LIKELY_SAFE": "Low Risk",
}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def send_discord_embed(webhook_url: str, embed: dict[str, Any]) -> bool:
    """Post a single embed to a Discord webhook without raising on failure."""
    url = (webhook_url or "").strip()
    if not url:
        return False

    payload = {
        "username": "checkyourSPAM Monitor",
        "embeds": [embed],
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code >= 300:
                logger.warning("Discord webhook returned HTTP %s", resp.status_code)
                return False
            return True
    except Exception as exc:
        logger.warning("Discord webhook delivery failed: %s", type(exc).__name__)
        return False


def build_email_processed_embed(
    report: AnalysisReport,
    sender_hash: str,
    daily_count: int,
    max_global: int,
) -> dict[str, Any]:
    """Build a strictly zero-PII Discord embed for a completed analysis job."""
    verdict_title = _VERDICT_TITLES.get(report.verdict, report.verdict)
    category = (report.ai.scam_category or "unknown").replace("_", " ").strip()
    color = _VERDICT_COLORS.get(report.verdict, _COLOR_AMBER)

    link_count = len(report.url_analyses)
    shot_count = sum(1 for ua in report.url_analyses if ua.screenshot and ua.screenshot.image_b64)
    file_count = len(report.email.attachments)
    ai_label = "Fallback" if report.ai.used_fallback else "Gemini"
    speed_s = report.processing_ms / 1000.0

    return {
        "title": f"{verdict_title} ({report.risk_score}/100) — {category}",
        "color": color,
        "fields": [
            {"name": "Job", "value": f"`{report.job_id[:8]}`", "inline": True},
            {"name": "Sender", "value": f"`hash:{sender_hash[:8]}`", "inline": True},
            {"name": "Mode", "value": f"`{report.email.analysis_mode}`", "inline": True},
            {
                "name": "Inspected",
                "value": f"{link_count} links · {shot_count} shots · {file_count} files",
                "inline": True,
            },
            {"name": "AI", "value": ai_label, "inline": True},
            {"name": "Speed", "value": f"{speed_s:.1f}s", "inline": True},
            {
                "name": "Daily Quota",
                "value": f"{daily_count} / {max_global}",
                "inline": True,
            },
        ],
        "footer": {"text": "checkyourspam.online · no PII logged"},
        "timestamp": _utc_iso(),
    }


async def notify_email_processed(
    report: AnalysisReport,
    sender_hash: str,
    daily_count: int,
    max_global: int,
    settings: Settings,
) -> bool:
    if not settings.discord_webhook_url or not settings.discord_notify_on_email:
        return False
    embed = build_email_processed_embed(report, sender_hash, daily_count, max_global)
    return await send_discord_embed(settings.discord_webhook_url, embed)


def build_link_processed_embed(
    report: LinkCheckReport,
    ip_hash: str,
    daily_count: int,
    max_global: int,
) -> dict[str, Any]:
    """Build a strictly zero-PII Discord embed for a completed web link check."""
    verdict_title = _VERDICT_TITLES.get(report.verdict, report.verdict)
    category = (report.ai.scam_category or "unknown").replace("_", " ").strip()
    color = _VERDICT_COLORS.get(report.verdict, _COLOR_AMBER)

    has_shot = bool(report.url_analysis.screenshot and report.url_analysis.screenshot.image_b64)
    hops = len(report.url_analysis.redirect_chain)
    ai_label = "Fallback" if report.ai.used_fallback else "Gemini"
    speed_s = report.processing_ms / 1000.0

    return {
        "title": f"Link Check: {verdict_title} ({report.risk_score}/100) — {category}",
        "color": color,
        "fields": [
            {"name": "Job", "value": f"`{report.job_id[:8]}`", "inline": True},
            {"name": "Client", "value": f"`ip:{ip_hash[:8]}`", "inline": True},
            {"name": "Hops / Shot", "value": f"{hops} · {'yes' if has_shot else 'no'}", "inline": True},
            {"name": "AI", "value": ai_label, "inline": True},
            {"name": "Speed", "value": f"{speed_s:.1f}s", "inline": True},
            {"name": "Link Quota", "value": f"{daily_count} / {max_global}", "inline": True},
        ],
        "footer": {"text": "checkyourLINK · no URL or PII logged"},
        "timestamp": _utc_iso(),
    }


async def notify_link_processed(
    report: LinkCheckReport,
    ip_hash: str,
    daily_count: int,
    max_global: int,
    settings: Settings,
) -> bool:
    if not settings.discord_webhook_url or not settings.discord_notify_on_email:
        return False
    embed = build_link_processed_embed(report, ip_hash, daily_count, max_global)
    return await send_discord_embed(settings.discord_webhook_url, embed)


async def notify_email_failed(
    job_id: str,
    sender_hash: str,
    error_type: str,
    settings: Settings,
) -> bool:
    if not settings.discord_webhook_url:
        return False
    embed = {
        "title": "Analysis Job Failed",
        "color": _COLOR_RED,
        "fields": [
            {"name": "Job", "value": f"`{job_id[:8]}`", "inline": True},
            {"name": "Sender", "value": f"`hash:{sender_hash[:8]}`", "inline": True},
            {"name": "Error", "value": f"`{error_type}`", "inline": True},
        ],
        "footer": {"text": "checkyourspam.online · no PII logged"},
        "timestamp": _utc_iso(),
    }
    return await send_discord_embed(settings.discord_webhook_url, embed)


def build_quota_alert_embed(
    kind: str,
    current: int,
    limit: int,
    sender_hash: str = "",
) -> dict[str, Any]:
    """Build a strictly zero-PII Discord embed for quota warnings and limits."""
    pct = int(round((current / limit) * 100)) if limit > 0 else 100

    if kind == "global_limit":
        title = f"Daily Global Quota Reached — {current} / {limit}"
        description = "New inbound submissions will be paused until 00:00 UTC."
        color = _COLOR_RED
        fields = [{"name": "Usage", "value": f"{current} / {limit} ({pct}%)", "inline": True}]
    elif kind == "sender_limit":
        title = f"Sender Daily Limit Reached — {current} / {limit}"
        description = "Additional submissions from this hashed sender are paused until 00:00 UTC."
        color = _COLOR_GOLD
        fields = [
            {"name": "Sender", "value": f"`hash:{sender_hash[:8]}`", "inline": True},
            {"name": "Limit", "value": f"{current} / {limit}", "inline": True},
        ]
    else:
        title = f"Daily Quota Warning — {current} / {limit} ({pct}%)"
        description = "Global daily quota is approaching the configured limit."
        color = _COLOR_AMBER
        fields = [{"name": "Usage", "value": f"{current} / {limit} ({pct}%)", "inline": True}]

    return {
        "title": title,
        "description": description,
        "color": color,
        "fields": fields,
        "footer": {"text": "checkyourspam.online · no PII logged"},
        "timestamp": _utc_iso(),
    }


async def notify_quota_alert(
    kind: str,
    current: int,
    limit: int,
    settings: Settings,
    sender_hash: str = "",
) -> bool:
    if not settings.discord_webhook_url:
        return False
    embed = build_quota_alert_embed(kind, current, limit, sender_hash=sender_hash)
    return await send_discord_embed(settings.discord_webhook_url, embed)


def collect_system_metrics(data_dir: Path, db_path: Path, spool_dir: Path) -> dict[str, Any]:
    """Collect lightweight server health metrics using only the Python stdlib."""
    metrics: dict[str, Any] = {
        "disk_used_gb": 0.0,
        "disk_free_gb": 0.0,
        "disk_total_gb": 0.0,
        "disk_used_pct": 0.0,
        "ram_used_mb": None,
        "ram_total_mb": None,
        "ram_used_pct": None,
        "load_1m": None,
        "db_size_mb": 0.0,
        "pending_spool_files": 0,
    }

    try:
        disk_target = data_dir if data_dir.exists() else Path(".")
        du = shutil.disk_usage(disk_target)
        metrics["disk_total_gb"] = round(du.total / (1024**3), 1)
        metrics["disk_free_gb"] = round(du.free / (1024**3), 1)
        metrics["disk_used_gb"] = round(du.used / (1024**3), 1)
        metrics["disk_used_pct"] = round((du.used / du.total) * 100, 1) if du.total else 0.0
    except Exception:
        pass

    try:
        if db_path.exists():
            metrics["db_size_mb"] = round(db_path.stat().st_size / (1024**2), 2)
    except Exception:
        pass

    try:
        if spool_dir.exists():
            metrics["pending_spool_files"] = sum(1 for _ in spool_dir.glob("*.eml"))
    except Exception:
        pass

    try:
        meminfo = Path("/proc/meminfo")
        if meminfo.exists():
            values: dict[str, int] = {}
            for line in meminfo.read_text(encoding="utf-8").splitlines():
                parts = line.split(":")
                if len(parts) == 2:
                    key = parts[0].strip()
                    val_str = parts[1].strip().split()[0]
                    values[key] = int(val_str)
            total_kb = values.get("MemTotal", 0)
            avail_kb = values.get("MemAvailable", 0)
            if total_kb > 0:
                used_kb = max(0, total_kb - avail_kb)
                metrics["ram_total_mb"] = round(total_kb / 1024)
                metrics["ram_used_mb"] = round(used_kb / 1024)
                metrics["ram_used_pct"] = round((used_kb / total_kb) * 100, 1)
    except Exception:
        pass

    try:
        load_fn = getattr(os, "getloadavg", None)
        if load_fn is not None:
            metrics["load_1m"] = round(float(load_fn()[0]), 2)
    except Exception:
        pass

    return metrics


def build_daily_health_embed(health_data: dict[str, Any]) -> dict[str, Any]:
    """Build the daily CheckYourSpam server health & activity summary embed."""
    services = health_data.get("services", {})
    daily = health_data.get("daily", {})
    totals = health_data.get("totals", {})
    metrics = health_data.get("metrics", {})
    daily_count = int(health_data.get("daily_count", 0))
    max_global = int(health_data.get("max_global", 90))

    api_ok = bool(services.get("api", False))
    renderer_ok = bool(services.get("renderer", False))
    redis_ok = bool(services.get("redis", False))
    all_up = api_ok and renderer_ok and redis_ok

    disk_pct = float(metrics.get("disk_used_pct", 0.0) or 0.0)
    spool_count = int(metrics.get("pending_spool_files", 0) or 0)
    failed_count = int(daily.get("failed", 0) or 0)

    if not all_up:
        status_text = "Degraded"
        color = _COLOR_RED
    elif disk_pct >= 85.0 or spool_count > 0 or failed_count > 0:
        status_text = "Healthy (Warnings)"
        color = _COLOR_AMBER
    else:
        status_text = "Healthy"
        color = _COLOR_GREEN

    def _svc_label(ok: bool) -> str:
        return "OK" if ok else "DOWN"

    services_val = (
        f"API: `{_svc_label(api_ok)}`\n"
        f"Renderer: `{_svc_label(renderer_ok)}`\n"
        f"Redis: `{_svc_label(redis_ok)}`"
    )

    avg_ms = int(daily.get("avg_processing_ms", 0) or 0)
    avg_s = f"{avg_ms / 1000.0:.1f}s" if avg_ms > 0 else "—"
    volume_val = (
        f"Total: **{daily.get('total_jobs', 0)}** ({daily.get('unique_senders', 0)} senders)\n"
        f"High Risk: **{daily.get('high_risk', 0)}** · Caution: **{daily.get('suspicious', 0)}** · Low: **{daily.get('likely_safe', 0)}**\n"
        f"Failed: **{failed_count}** · Avg speed: **{avg_s}**"
    )

    feeds = daily.get("feeds", {})
    op_count = feeds.get("openphish", {}).get("count", 0)
    uh_count = feeds.get("urlhaus", {}).get("count", 0)
    if uh_count == 0 and health_data.get("urlhaus_configured") is False:
        uh_label = "needs Auth-Key"
    else:
        uh_label = f"{uh_count:,}"
    feeds_val = f"OpenPhish: `{op_count:,}`\nURLhaus: `{uh_label}`"

    ram_line = (
        f"RAM: `{metrics['ram_used_mb']} / {metrics['ram_total_mb']} MB ({metrics['ram_used_pct']}%)`"
        if metrics.get("ram_total_mb")
        else "RAM: `n/a`"
    )
    load_line = f"Load (1m): `{metrics['load_1m']}`" if metrics.get("load_1m") is not None else "Load (1m): `n/a`"
    resources_val = (
        f"Disk: `{metrics.get('disk_used_gb', 0)} / {metrics.get('disk_total_gb', 0)} GB ({disk_pct}%)`\n"
        f"{ram_line}\n"
        f"{load_line}\n"
        f"DB: `{metrics.get('db_size_mb', 0)} MB` · Spool: `{spool_count}`"
    )

    totals_val = (
        f"Analyzed: **{totals.get('total_analyzed', 0)}**\n"
        f"High: {totals.get('high_risk', 0)} · Caution: {totals.get('suspicious', 0)} · Low: {totals.get('likely_safe', 0)}"
    )

    quota_val = f"Email: `{daily_count} / {max_global}`"
    if "link_daily_count" in health_data and "link_max_global" in health_data:
        quota_val += f"\nLinks: `{health_data['link_daily_count']} / {health_data['link_max_global']}`"

    return {
        "title": f"Daily Server Health — {status_text}",
        "color": color,
        "fields": [
            {"name": "Services", "value": services_val, "inline": True},
            {"name": "Quota Today", "value": quota_val, "inline": True},
            {"name": "Threat Feeds", "value": feeds_val, "inline": True},
            {"name": "Last 24h Activity", "value": volume_val, "inline": False},
            {"name": "Resources", "value": resources_val, "inline": True},
            {"name": "30-Day Totals", "value": totals_val, "inline": True},
        ],
        "footer": {"text": "checkyourspam.online · daily health summary · no PII logged"},
        "timestamp": _utc_iso(),
    }


async def send_daily_health_summary(health_data: dict[str, Any], settings: Settings) -> bool:
    webhook_url = settings.discord_health_webhook_url or settings.discord_webhook_url
    if not webhook_url:
        return False
    embed = build_daily_health_embed(health_data)
    return await send_discord_embed(webhook_url, embed)
