from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from contextlib import asynccontextmanager
from email import message_from_bytes, policy
from pathlib import Path
from typing import AsyncIterator

import httpx
from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response

from app.analyzers.kasm_client import launch_kasm_browser
from app.config import get_settings
from app.models import LinkCheckRequest
from app.reporting.discord_notifier import notify_quota_alert
from app.security import (
    CONTROL_CHARS_RE,
    check_submitter_authentication,
    hash_identifier,
    is_loop_or_auto_email,
    validate_url_ssrf,
    verify_webhook_signature,
)
from app.storage import Storage

LANDING_HTML_PATH = Path(__file__).parent / "templates" / "landing.html"
_stats_cache: dict[str, object] = {"ts": 0.0, "data": None}
_link_stats_cache: dict[str, object] = {"ts": 0.0, "data": None}

settings = get_settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logger = logging.getLogger("email_analyzer.api")


class _HealthCheckFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return "GET /health " not in record.getMessage()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _HealthCheckFilter) for f in access_logger.filters):
        access_logger.addFilter(_HealthCheckFilter())

    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.spool_dir.mkdir(parents=True, exist_ok=True)
    settings.tldextract_cache_dir.mkdir(parents=True, exist_ok=True)

    storage = Storage(settings.db_path)
    await storage.init()
    app.state.storage = storage

    redis_pool: ArqRedis = await create_pool(RedisSettings.from_dsn(settings.redis_url))
    app.state.redis = redis_pool

    logger.info("API started; spool=%s db=%s", settings.spool_dir, settings.db_path)
    try:
        yield
    finally:
        await redis_pool.close()
        await storage.close()
        logger.info("API stopped.")


app = FastAPI(
    title="checkyourSPAM Email Analyzer API",
    version="0.1.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.link_check_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)

_JOB_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def _normalize_submitted_url(raw: str) -> str:
    cleaned = CONTROL_CHARS_RE.sub("", (raw or "").strip())
    if not cleaned:
        return ""
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    return cleaned


def _extract_client_ip(request: Request) -> str:
    cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
    if cf_ip:
        return cf_ip
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        return xff.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _turnstile_is_enabled() -> bool:
    return bool(settings.turnstile_site_key.strip() and settings.turnstile_secret_key.strip())


async def _verify_turnstile(token: str, remote_ip: str, secret: str) -> bool:
    if not token or not secret:
        return False
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                _TURNSTILE_VERIFY_URL,
                data={
                    "secret": secret,
                    "response": token,
                    "remoteip": remote_ip,
                },
            )
            if resp.status_code != 200:
                logger.warning("Turnstile verify returned HTTP %d", resp.status_code)
                return False
            data = resp.json()
            return bool(data.get("success"))
    except Exception as exc:
        logger.warning("Turnstile verify failed: %s", type(exc).__name__)
        return False


def _ssrf_error_message(reason: str) -> str:
    if reason.startswith("disallowed_scheme"):
        return "Only http:// and https:// web links can be checked."
    if reason in {"blocked_hostname", "blocked_private_ip"} or reason.startswith("blocked_resolved_ip"):
        return "Private, local, or internal network addresses cannot be scanned."
    if reason in {"dns_resolution_failed", "no_dns_records"}:
        return "Could not resolve that domain name — double-check the URL for typos."
    return "Please enter a valid web address (for example, https://example.com)."


FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="14" fill="#08090c"/>'
    '<rect x="2" y="2" width="60" height="60" rx="12" fill="none" stroke="#ffffff" stroke-opacity="0.08" stroke-width="1.5"/>'
    '<rect x="10" y="14" width="40" height="30" rx="4" fill="#11131a"/>'
    '<path d="M12.5 41.5L23.5 30.5M47.5 41.5L36.5 30.5" fill="none" stroke="#a1a1aa" stroke-opacity="0.55" stroke-width="2.2" stroke-linecap="round"/>'
    '<path d="M12 16.5L30 30.5L48 16.5" fill="none" stroke="#f4f4f5" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>'
    '<rect x="10" y="14" width="40" height="30" rx="4" fill="none" stroke="#f4f4f5" stroke-width="3.2" stroke-linejoin="round"/>'
    '<path d="M45 31.2L32.4 36.4v9.3c0 7.4 5.3 13.7 12.6 15.4 7.3-1.7 12.6-8 12.6-15.4v-9.3L45 31.2z" fill="#08090c"/>'
    '<path d="M45 33L34 37.5v8.2c0 6.5 4.7 12.1 11 13.6 6.3-1.5 11-7.1 11-13.6v-8.2L45 33z" fill="#08090c" stroke="#10b981" stroke-width="2.6" stroke-linejoin="round"/>'
    '<path d="M40.3 45.8l3.2 3.2 6.3-6.7" fill="none" stroke="#10b981" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>'
    '</svg>'
)


@app.get("/favicon.svg")
@app.get("/favicon.ico")
async def favicon() -> Response:
    return Response(
        content=FAVICON_SVG,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/", response_class=HTMLResponse)
async def landing_page() -> HTMLResponse:
    if LANDING_HTML_PATH.exists():
        return HTMLResponse(content=LANDING_HTML_PATH.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>checkyourspam.online</h1>", status_code=200)


@app.get("/api/stats")
async def public_stats(request: Request) -> JSONResponse:
    now = time.monotonic()
    cached_ts = float(_stats_cache.get("ts") or 0.0)
    cached_data = _stats_cache.get("data")
    if cached_data is not None and (now - cached_ts) < 60.0:
        return JSONResponse(content=cached_data)

    storage: Storage = request.app.state.storage
    stats = await storage.get_public_stats()
    _stats_cache["ts"] = now
    _stats_cache["data"] = stats
    return JSONResponse(content=stats)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "email-analyzer-api"}


@app.get("/api/link-check/config")
async def link_check_config() -> JSONResponse:
    turnstile_on = _turnstile_is_enabled()
    return JSONResponse(
        content={
            "enabled": settings.link_check_enabled,
            "turnstile_enabled": turnstile_on,
            "turnstile_site_key": settings.turnstile_site_key.strip() if turnstile_on else "",
            "max_per_ip_per_day": settings.link_check_max_per_ip_per_day,
            "max_global_per_day": settings.link_check_max_global_per_day,
            "kasm_enabled": settings.kasm_enabled,
            "kasm_max_slots": len(settings.kasm_slot_user_id_list),
        },
        headers={"Cache-Control": "no-store"},
    )


@app.get("/api/link-check/stats")
async def link_check_stats(request: Request) -> JSONResponse:
    now = time.monotonic()
    cached_ts = float(_link_stats_cache.get("ts") or 0.0)
    cached_data = _link_stats_cache.get("data")
    if cached_data is not None and (now - cached_ts) < 30.0:
        return JSONResponse(content=cached_data, headers={"Cache-Control": "no-store"})

    storage: Storage = request.app.state.storage
    stats = await storage.get_link_public_stats()
    _link_stats_cache["ts"] = now
    _link_stats_cache["data"] = stats
    return JSONResponse(content=stats, headers={"Cache-Control": "no-store"})


@app.post("/api/link-check")
async def submit_link_check(payload: LinkCheckRequest, request: Request) -> JSONResponse:
    if not settings.link_check_enabled:
        return JSONResponse(
            status_code=503,
            content={"status": "disabled", "error": "Link checking is temporarily unavailable."},
        )

    normalized_url = _normalize_submitted_url(payload.url)
    if not normalized_url or len(normalized_url) > 2048:
        return JSONResponse(
            status_code=400,
            content={"status": "invalid", "error": "Please enter a valid web address."},
        )

    ok, _ips, reason = await asyncio.to_thread(validate_url_ssrf, normalized_url)
    if not ok:
        return JSONResponse(
            status_code=400,
            content={"status": "invalid", "error": _ssrf_error_message(reason)},
        )

    client_ip = _extract_client_ip(request)
    if _turnstile_is_enabled():
        verified = await _verify_turnstile(
            payload.turnstile_token.strip(),
            client_ip,
            settings.turnstile_secret_key.strip(),
        )
        if not verified:
            return JSONResponse(
                status_code=403,
                content={
                    "status": "forbidden",
                    "error": "Bot verification failed. Please complete the check and try again.",
                },
            )

    storage: Storage = request.app.state.storage
    ip_hash = hash_identifier(client_ip)
    allowed, quota_reason = await storage.check_and_increment_link_quota(
        ip_hash=ip_hash,
        max_per_ip=settings.link_check_max_per_ip_per_day,
        max_global=settings.link_check_max_global_per_day,
    )
    today_utc = Storage._today_utc()
    if not allowed:
        logger.info("Link check rate limited (reason=%s ip_hash=%s)", quota_reason, ip_hash[:12])
        if quota_reason == "link_global_daily_quota_exceeded":
            if await storage.mark_alert_sent_once(f"discord:link_quota:global:100:{today_utc}"):
                await notify_quota_alert(
                    "global_limit",
                    settings.link_check_max_global_per_day,
                    settings.link_check_max_global_per_day,
                    settings,
                )
            msg = "Daily global link-check capacity has been reached. Please try again tomorrow (00:00 UTC)."
        else:
            msg = f"You have reached today's limit of {settings.link_check_max_per_ip_per_day} link checks. Please try again tomorrow (00:00 UTC)."
        return JSONResponse(
            status_code=429,
            content={"status": "rate_limited", "error": msg},
        )

    redis_pool: ArqRedis = request.app.state.redis
    cache_key = f"linkcache:{hash_identifier(normalized_url)}"
    cached_raw = await redis_pool.get(cache_key)
    if cached_raw:
        if isinstance(cached_raw, (bytes, bytearray)):
            cached_raw = cached_raw.decode("utf-8")
        try:
            cached_report = json.loads(cached_raw)
            cached_report["cached"] = True
            cached_job_id = str(cached_report.get("job_id") or "")
            if _JOB_ID_RE.match(cached_job_id):
                await redis_pool.set(
                    f"linkjob:{cached_job_id}",
                    json.dumps(
                        {
                            "status": "completed",
                            "stage": "completed",
                            "stage_label": "Analysis complete",
                            "report": cached_report,
                        }
                    ),
                    ex=settings.link_check_result_ttl_seconds,
                )
            return JSONResponse(
                status_code=200,
                content={
                    "status": "completed",
                    "job_id": cached_job_id,
                    "cached": True,
                    "report": cached_report,
                },
                headers={"Cache-Control": "no-store"},
            )
        except Exception:
            logger.warning("Failed to decode cached link report; running fresh scan.")

    job_id = uuid.uuid4().hex
    initial_state = {
        "status": "queued",
        "stage": "queued",
        "stage_label": "Queued for analysis...",
    }
    await redis_pool.set(
        f"linkjob:{job_id}",
        json.dumps(initial_state),
        ex=settings.link_check_result_ttl_seconds,
    )
    await storage.log_link_job(job_id=job_id, ip_hash=ip_hash, status="queued")

    await redis_pool.enqueue_job(
        "analyze_link",
        job_id,
        normalized_url,
        ip_hash,
        _job_id=job_id,
    )
    logger.info("Queued link job=%s ip_hash=%s", job_id, ip_hash[:12])
    return JSONResponse(
        status_code=202,
        content={"status": "queued", "job_id": job_id},
        headers={"Cache-Control": "no-store"},
    )


@app.get("/api/link-check/{job_id}")
async def get_link_check_status(job_id: str, request: Request) -> JSONResponse:
    if not _JOB_ID_RE.match(job_id):
        return JSONResponse(
            status_code=400,
            content={"status": "invalid", "error": "Invalid job ID."},
        )

    redis_pool: ArqRedis = request.app.state.redis
    raw_state = await redis_pool.get(f"linkjob:{job_id}")
    if not raw_state:
        return JSONResponse(
            status_code=404,
            content={"status": "not_found", "error": "Report expired or not found."},
            headers={"Cache-Control": "no-store"},
        )

    if isinstance(raw_state, (bytes, bytearray)):
        raw_state = raw_state.decode("utf-8")

    return JSONResponse(
        status_code=200,
        content=json.loads(raw_state),
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/link-check/{job_id}/browse")
async def launch_manual_browser(job_id: str, request: Request) -> JSONResponse:
    if not settings.kasm_enabled:
        return JSONResponse(
            status_code=503,
            content={
                "status": "disabled",
                "error": "Manual isolated browsing is not configured right now.",
            },
            headers={"Cache-Control": "no-store"},
        )

    if not _JOB_ID_RE.match(job_id):
        return JSONResponse(
            status_code=400,
            content={"status": "invalid", "error": "Invalid job ID."},
            headers={"Cache-Control": "no-store"},
        )

    redis_pool: ArqRedis = request.app.state.redis
    raw_state = await redis_pool.get(f"linkjob:{job_id}")
    if not raw_state:
        return JSONResponse(
            status_code=404,
            content={
                "status": "not_found",
                "error": "This scan report has expired. Please run a fresh link check first.",
            },
            headers={"Cache-Control": "no-store"},
        )

    if isinstance(raw_state, (bytes, bytearray)):
        raw_state = raw_state.decode("utf-8")

    try:
        state = json.loads(raw_state)
    except Exception:
        return JSONResponse(
            status_code=404,
            content={
                "status": "not_found",
                "error": "This scan report has expired. Please run a fresh link check first.",
            },
            headers={"Cache-Control": "no-store"},
        )

    if state.get("status") != "completed" or not isinstance(state.get("report"), dict):
        return JSONResponse(
            status_code=404,
            content={
                "status": "not_found",
                "error": "This scan report is not ready yet or has expired.",
            },
            headers={"Cache-Control": "no-store"},
        )

    ua = state["report"].get("url_analysis") or {}
    target_url = str(ua.get("final_url") or ua.get("original_url") or "").strip()
    ok, _ips, reason = await asyncio.to_thread(validate_url_ssrf, target_url)
    if not ok:
        return JSONResponse(
            status_code=400,
            content={"status": "invalid", "error": _ssrf_error_message(reason)},
            headers={"Cache-Control": "no-store"},
        )

    client_ip = _extract_client_ip(request)
    ip_hash = hash_identifier(client_ip)
    storage: Storage = request.app.state.storage
    allowed, quota_reason = await storage.check_and_increment_kasm_quota(
        ip_hash=ip_hash,
        max_per_ip=settings.kasm_max_sessions_per_ip_per_day,
        max_global=settings.kasm_max_sessions_global_per_day,
    )
    if not allowed:
        if quota_reason == "kasm_global_daily_quota_exceeded":
            msg = "Daily isolated browser session capacity has been reached. Please try again tomorrow (00:00 UTC)."
        else:
            msg = f"You have reached today's limit of {settings.kasm_max_sessions_per_ip_per_day} isolated browser sessions."
        return JSONResponse(
            status_code=429,
            content={"status": "rate_limited", "error": msg},
            headers={"Cache-Control": "no-store"},
        )

    result = await launch_kasm_browser(target_url, settings)
    if result.busy:
        return JSONResponse(
            status_code=429,
            content={"status": "busy", "busy": True, "error": result.error},
            headers={"Cache-Control": "no-store"},
        )
    if not result.ok:
        return JSONResponse(
            status_code=502,
            content={
                "status": "error",
                "error": "Could not start the isolated browser right now. Please try again shortly.",
            },
            headers={"Cache-Control": "no-store"},
        )

    logger.info("Launched Kasm session for job=%s ip_hash=%s", job_id[:8], ip_hash[:12])
    return JSONResponse(
        status_code=200,
        content={
            "status": "ready",
            "url": result.url,
            "kasm_id": result.kasm_id,
        },
        headers={"Cache-Control": "no-store"},
    )


@app.post("/webhook/email")
async def ingest_email(request: Request) -> JSONResponse:
    content_length_header = request.headers.get("content-length")
    if content_length_header:
        try:
            if int(content_length_header) > settings.max_email_size_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"status": "rejected", "reason": "payload_too_large"},
                )
        except ValueError:
            pass

    raw_body = await request.body()
    if len(raw_body) > settings.max_email_size_bytes:
        return JSONResponse(
            status_code=413,
            content={"status": "rejected", "reason": "payload_too_large"},
        )

    timestamp = request.headers.get("x-webhook-timestamp")
    signature = request.headers.get("x-webhook-signature")
    valid, reason = verify_webhook_signature(
        raw_body=raw_body,
        timestamp=timestamp,
        signature=signature,
        secret=settings.webhook_secret,
        max_age_seconds=settings.webhook_max_age_seconds,
    )
    if not valid:
        logger.warning("Rejected webhook signature: %s", reason)
        return JSONResponse(
            status_code=401,
            content={"status": "unauthorized", "reason": reason},
        )

    envelope_from = (request.headers.get("x-envelope-from") or "").strip()
    envelope_to = (request.headers.get("x-envelope-to") or settings.check_address).strip()

    # Defense-in-depth loop guard on top of the Cloudflare Worker check
    try:
        parsed_headers_msg = message_from_bytes(raw_body, policy=policy.default)
        header_map = {k: str(v) for k, v in parsed_headers_msg.items()}
    except Exception:
        header_map = {}

    if is_loop_or_auto_email(envelope_from, header_map, settings.check_address):
        logger.info("Ignored email via loop guard (from_hash=%s)", hash_identifier(envelope_from)[:12])
        return JSONResponse(
            status_code=200,
            content={"status": "ignored", "reason": "loop_guard"},
        )

    if settings.require_authenticated_submitter:
        auth_ok, auth_reason = check_submitter_authentication(header_map)
        if not auth_ok:
            logger.info(
                "Ignored unauthenticated submitter (reason=%s from_hash=%s)",
                auth_reason,
                hash_identifier(envelope_from)[:12],
            )
            return JSONResponse(
                status_code=200,
                content={"status": "ignored", "reason": "unauthenticated_submitter"},
            )

    outer_message_id = ""
    for k, v in header_map.items():
        if k.lower() == "message-id":
            outer_message_id = v.strip()
            break

    storage: Storage = request.app.state.storage
    sender_hash = hash_identifier(envelope_from)
    allowed, quota_reason = await storage.check_and_increment_quota(
        sender_hash=sender_hash,
        max_per_sender=settings.max_emails_per_sender_per_day,
        max_global=settings.max_emails_global_per_day,
    )
    today_utc = Storage._today_utc()
    if not allowed:
        logger.info("Rate limited email (reason=%s sender_hash=%s)", quota_reason, sender_hash[:12])
        if quota_reason == "global_daily_quota_exceeded":
            if await storage.mark_alert_sent_once(f"discord:quota:global:100:{today_utc}"):
                await notify_quota_alert(
                    "global_limit",
                    settings.max_emails_global_per_day,
                    settings.max_emails_global_per_day,
                    settings,
                )
        elif quota_reason == "sender_daily_quota_exceeded":
            if await storage.mark_alert_sent_once(f"discord:quota:sender:{sender_hash[:12]}:{today_utc}"):
                await notify_quota_alert(
                    "sender_limit",
                    settings.max_emails_per_sender_per_day,
                    settings.max_emails_per_sender_per_day,
                    settings,
                    sender_hash=sender_hash,
                )
        # Return 200 so Cloudflare Worker does not treat quota limits as transient errors
        return JSONResponse(
            status_code=200,
            content={"status": "rate_limited", "reason": quota_reason},
        )

    if settings.discord_webhook_url:
        daily_count = await storage.get_daily_global_count()
        warn_threshold = max(
            1, (settings.max_emails_global_per_day * settings.discord_quota_warn_percent + 99) // 100
        )
        if daily_count >= settings.max_emails_global_per_day:
            if await storage.mark_alert_sent_once(f"discord:quota:global:100:{today_utc}"):
                await notify_quota_alert(
                    "global_limit",
                    daily_count,
                    settings.max_emails_global_per_day,
                    settings,
                )
        elif daily_count >= warn_threshold:
            if await storage.mark_alert_sent_once(f"discord:quota:global:warn:{today_utc}"):
                await notify_quota_alert(
                    "global_warning",
                    daily_count,
                    settings.max_emails_global_per_day,
                    settings,
                )

    job_id = uuid.uuid4().hex
    spool_path = settings.spool_dir / f"{job_id}.eml"
    spool_path.write_bytes(raw_body)

    await storage.log_job(job_id=job_id, sender_hash=sender_hash, status="queued")

    redis_pool: ArqRedis = request.app.state.redis
    await redis_pool.enqueue_job(
        "analyze_email",
        job_id,
        envelope_from,
        envelope_to,
        str(spool_path),
        outer_message_id,
        _job_id=job_id,
    )

    logger.info(
        "Queued job=%s size=%d sender_hash=%s",
        job_id,
        len(raw_body),
        sender_hash[:12],
    )
    return JSONResponse(
        status_code=202,
        content={"status": "queued", "job_id": job_id},
    )
