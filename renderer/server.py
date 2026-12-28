from __future__ import annotations

import asyncio
import base64
import hmac
import ipaddress
import logging
import os
import socket
from contextlib import asynccontextmanager
from typing import AsyncIterator
from urllib.parse import urljoin, urlsplit

from fastapi import FastAPI, Header, HTTPException
from playwright.async_api import Browser, async_playwright
from pydantic import BaseModel

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("email_analyzer.renderer")


class _HealthCheckFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return "GET /health " not in record.getMessage()

RENDERER_TOKEN = os.environ.get("RENDERER_TOKEN", "")
MAX_CONCURRENT_PAGES = int(os.environ.get("MAX_CONCURRENT_PAGES", "3"))
ALLOWED_SCHEMES = {"http", "https"}
LOGIN_KEYWORDS = ("password", "sign in", "log in", "login", "verify your account", "enter code", "passcode")
EXFIL_ENDPOINTS = (
    "api.telegram.org",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "webhook.site",
    "formsubmit.co",
    "getform.io",
    "pipedream.net",
)


def _base_domain(host: str) -> str:
    parts = (host or "").lower().rstrip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common 2-label ccTLDs (e.g. .co.uk, .com.au)
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _validate_url_ssrf(url: str) -> tuple[bool, str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False, "malformed_url"
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"disallowed_scheme:{scheme}"
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        return False, "missing_host"
    if host in {"localhost", "localhost.localdomain"} or host.endswith(
        (".local", ".internal", ".localhost", ".arpa")
    ):
        return False, "blocked_host"

    try:
        ipaddress.ip_address(host.strip("[]"))
        return (_is_public_ip(host), "ok" if _is_public_ip(host) else "blocked_private_ip")
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(
            host, parts.port or (443 if scheme == "https" else 80), proto=socket.IPPROTO_TCP
        )
    except socket.gaierror:
        return False, "dns_resolution_failed"

    if not infos:
        return False, "no_dns_records"

    for info in infos:
        ip_str = info[4][0]
        if not _is_public_ip(ip_str):
            return False, f"blocked_private_ip:{ip_str}"
    return True, "ok"


class ScreenshotRequest(BaseModel):
    url: str


class ScreenshotResponse(BaseModel):
    url: str
    final_url: str = ""
    page_title: str = ""
    has_password_form: bool = False
    has_login_keywords: bool = False
    form_action_domains: list[str] = []
    cross_domain_form_action: bool = False
    exfil_endpoint_detected: bool = False
    image_b64: str | None = None
    mime_type: str = "image/jpeg"
    error: str | None = None


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _HealthCheckFilter) for f in access_logger.filters):
        access_logger.addFilter(_HealthCheckFilter())

    pw = await async_playwright().start()
    browser: Browser = await pw.chromium.launch(
        headless=True,
        args=[
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
            "--no-first-run",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-sync",
        ],
    )
    app.state.browser = browser
    app.state.semaphore = asyncio.Semaphore(MAX_CONCURRENT_PAGES)
    logger.info("Renderer started (max_concurrent_pages=%d)", MAX_CONCURRENT_PAGES)
    try:
        yield
    finally:
        await browser.close()
        await pw.stop()
        logger.info("Renderer stopped.")


app = FastAPI(title="Isolated Screenshot Renderer", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "renderer"}


@app.post("/screenshot", response_model=ScreenshotResponse)
async def take_screenshot(
    req: ScreenshotRequest,
    x_renderer_token: str | None = Header(default=None),
) -> ScreenshotResponse:
    if RENDERER_TOKEN:
        if not x_renderer_token or not hmac.compare_digest(x_renderer_token, RENDERER_TOKEN):
            raise HTTPException(status_code=401, detail="Invalid renderer token")

    ok, reason = await asyncio.to_thread(_validate_url_ssrf, req.url)
    if not ok:
        return ScreenshotResponse(url=req.url, error=f"ssrf_blocked:{reason}")

    browser: Browser = app.state.browser
    semaphore: asyncio.Semaphore = app.state.semaphore

    async with semaphore:
        context = await browser.new_context(
            accept_downloads=False,
            viewport={"width": 1280, "height": 800},
            ignore_https_errors=True,
            java_script_enabled=True,
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
        )
        try:
            exfil_seen = False

            async def _route_guard(route) -> None:
                nonlocal exfil_seen
                req_url = route.request.url
                req_lower = req_url.lower()
                if route.request.method.upper() == "POST" and any(ep in req_lower for ep in EXFIL_ENDPOINTS):
                    exfil_seen = True
                scheme = urlsplit(req_url).scheme.lower()
                # Allow safe inline data/blob assets, block dangerous schemes & private IPs
                if scheme in {"data", "blob", "about"}:
                    if route.request.is_navigation_request() and scheme != "about":
                        await route.abort()
                        return
                    await route.continue_()
                    return
                if scheme not in ALLOWED_SCHEMES:
                    await route.abort()
                    return
                allowed, _ = await asyncio.to_thread(_validate_url_ssrf, req_url)
                if not allowed:
                    await route.abort()
                    return
                await route.continue_()

            await context.route("**/*", _route_guard)
            page = await context.new_page()
            page.set_default_timeout(12000)

            await page.goto(req.url, wait_until="domcontentloaded", timeout=15000)
            # Brief settle for JS-rendered login pages
            await page.wait_for_timeout(1800)

            final_url = page.url
            page_title = (await page.title() or "")[:200]
            has_password_form = bool(await page.locator("input[type='password']").count() > 0)
            body_text = ((await page.inner_text("body")) or "")[:4000].lower() if await page.locator("body").count() > 0 else ""
            has_login_keywords = any(kw in body_text for kw in LOGIN_KEYWORDS)

            # Inspect <form action="..."> targets for cross-domain posting or known exfil webhooks
            raw_actions = await page.evaluate(
                "() => Array.from(document.querySelectorAll('form')).map(f => f.getAttribute('action') || '')"
            )
            page_base = _base_domain(urlsplit(final_url).hostname or "")
            form_action_domains: list[str] = []
            cross_domain_form_action = False
            for action in raw_actions or []:
                action_str = str(action).strip()
                if not action_str or action_str.startswith("#"):
                    continue
                resolved = urljoin(final_url, action_str)
                resolved_lower = resolved.lower()
                if any(ep in resolved_lower for ep in EXFIL_ENDPOINTS):
                    exfil_seen = True
                action_host = (urlsplit(resolved).hostname or "").lower().rstrip(".")
                if action_host and _base_domain(action_host) != page_base:
                    cross_domain_form_action = True
                    if action_host not in form_action_domains:
                        form_action_domains.append(action_host)

            img_bytes = await page.screenshot(type="jpeg", quality=78, full_page=False)
            img_b64 = base64.b64encode(img_bytes).decode("ascii")

            return ScreenshotResponse(
                url=req.url,
                final_url=final_url,
                page_title=page_title,
                has_password_form=has_password_form,
                has_login_keywords=has_login_keywords,
                form_action_domains=form_action_domains[:5],
                cross_domain_form_action=cross_domain_form_action,
                exfil_endpoint_detected=exfil_seen,
                image_b64=img_b64,
                mime_type="image/jpeg",
            )
        except Exception as exc:
            logger.warning("Failed screenshot for %s: %s", req.url, exc)
            return ScreenshotResponse(url=req.url, error=str(exc)[:180])
        finally:
            await context.close()
