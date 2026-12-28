from __future__ import annotations

import asyncio
import logging

import httpx

from app.models import ScreenshotResult

logger = logging.getLogger("email_analyzer.screenshot_client")


async def capture_screenshot(
    url: str,
    renderer_url: str,
    renderer_token: str,
    timeout_seconds: int = 25,
) -> ScreenshotResult:
    """Request a sandboxed screenshot from the isolated Playwright renderer container."""
    endpoint = f"{renderer_url.rstrip('/')}/screenshot"
    headers = {"X-Renderer-Token": renderer_token} if renderer_token else {}
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            resp = await client.post(endpoint, json={"url": url}, headers=headers)
            if resp.status_code != 200:
                return ScreenshotResult(
                    url=url,
                    error=f"renderer_http_{resp.status_code}",
                )
            return ScreenshotResult.model_validate(resp.json())
    except Exception as exc:
        logger.warning("Screenshot capture failed for %s: %s", url, exc)
        return ScreenshotResult(url=url, error=str(exc)[:180])


async def capture_screenshots(
    urls: list[str],
    renderer_url: str,
    renderer_token: str,
    timeout_seconds: int = 25,
) -> list[ScreenshotResult]:
    if not urls:
        return []
    return list(
        await asyncio.gather(
            *[
                capture_screenshot(u, renderer_url, renderer_token, timeout_seconds)
                for u in urls
            ]
        )
    )
