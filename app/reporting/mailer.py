from __future__ import annotations

import base64
import logging
from typing import Any

import httpx

from app.config import Settings

logger = logging.getLogger("email_analyzer.mailer")

RESEND_API_URL = "https://api.resend.com/emails"


async def send_report_email(
    to_address: str,
    subject: str,
    html_body: str,
    text_body: str,
    json_report_bytes: bytes,
    inline_images: list[dict[str, str]],
    settings: Settings,
    in_reply_to: str = "",
) -> dict[str, Any]:
    """Send the analysis report via Resend REST API with inline CID screenshots."""
    if not settings.resend_api_key:
        logger.warning("RESEND_API_KEY not configured; skipping outbound email to %s", to_address)
        return {"skipped": True, "reason": "missing_resend_api_key"}

    attachments: list[dict[str, str]] = [
        {
            "filename": "analysis-report.json",
            "content": base64.b64encode(json_report_bytes).decode("ascii"),
            "content_type": "application/json",
        }
    ]
    for img in inline_images:
        attachments.append(
            {
                "filename": img["filename"],
                "content": img["content_b64"],
                "content_type": img["content_type"],
                "content_id": img["cid"],
            }
        )

    headers: dict[str, str] = {
        "Auto-Submitted": "auto-replied",
        "X-Auto-Response-Suppress": "All",
    }
    reply_id = (in_reply_to or "").strip()
    if reply_id.startswith("<") and reply_id.endswith(">") and "\n" not in reply_id and "\r" not in reply_id:
        headers["In-Reply-To"] = reply_id
        headers["References"] = reply_id

    payload: dict[str, Any] = {
        "from": settings.reply_from_address,
        "to": [to_address],
        "subject": subject,
        "html": html_body,
        "text": text_body,
        "headers": headers,
        "attachments": attachments,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            RESEND_API_URL,
            headers={
                "Authorization": f"Bearer {settings.resend_api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        if resp.status_code >= 300:
            logger.error("Resend API error HTTP %d: %s", resp.status_code, resp.text[:400])
            resp.raise_for_status()
        return resp.json()
