from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

import httpx

from app.config import Settings

logger = logging.getLogger("email_analyzer.kasm")

_ACTIVE_STATUSES = {"requested", "starting", "running"}
_kasm_slot_lock = asyncio.Lock()


@dataclass
class KasmSessionResult:
    ok: bool
    busy: bool = False
    url: str = ""
    kasm_id: str = ""
    error: str = ""


def _norm_uuid(value: str) -> str:
    return (value or "").strip().replace("-", "").lower()


def _build_full_kasm_url(kasm_host: str, kasm_url: str) -> str:
    raw = (kasm_url or "").strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        return raw
    base = kasm_host.strip().rstrip("/")
    if raw.startswith("/"):
        return f"{base}{raw}"
    return f"{base}/{raw}"


async def launch_kasm_browser(target_url: str, settings: Settings) -> KasmSessionResult:
    """Allocate a free Kasm slot user and launch an ephemeral Firefox session opened to target_url."""
    if not settings.kasm_enabled:
        return KasmSessionResult(ok=False, error="kasm_not_configured")

    base = settings.kasm_host.strip().rstrip("/")
    auth_payload = {
        "api_key": settings.kasm_api_key.strip(),
        "api_key_secret": settings.kasm_api_key_secret.strip(),
    }
    slots = settings.kasm_slot_user_id_list

    async with _kasm_slot_lock:
        try:
            async with httpx.AsyncClient(timeout=settings.kasm_request_timeout_seconds) as client:
                # 1. Inspect currently active Kasm sessions
                list_resp = await client.post(
                    f"{base}/api/public/get_kasms",
                    json=auth_payload,
                )
                if list_resp.status_code != 200:
                    logger.warning("Kasm get_kasms returned HTTP %d", list_resp.status_code)
                    return KasmSessionResult(ok=False, error="kasm_list_failed")

                kasms = list_resp.json().get("kasms") or []
                busy_users = {
                    _norm_uuid(str(k.get("user_id") or ""))
                    for k in kasms
                    if str(k.get("operational_status") or "").lower() in _ACTIVE_STATUSES
                }

                free_user_id = next(
                    (_norm_uuid(uid) for uid in slots if _norm_uuid(uid) not in busy_users),
                    None,
                )
                if not free_user_id:
                    return KasmSessionResult(
                        ok=False,
                        busy=True,
                        error=f"All {len(slots)} isolated browser sessions are currently in use. Please try again in a few minutes.",
                    )

                # 2. Best-effort logout to revoke any stale session token from a previous visitor
                try:
                    logout_resp = await client.post(
                        f"{base}/api/public/logout_user",
                        json={
                            **auth_payload,
                            "target_user": {"user_id": free_user_id},
                        },
                    )
                    if logout_resp.status_code not in {200, 404}:
                        logger.warning(
                            "Kasm logout_user returned HTTP %d for slot=%s",
                            logout_resp.status_code,
                            free_user_id[:8],
                        )
                except Exception as exc:
                    logger.warning(
                        "Kasm logout_user error for slot=%s: %s",
                        free_user_id[:8],
                        type(exc).__name__,
                    )

                # 3. Launch a fresh Firefox session pre-opened to target_url
                req_resp = await client.post(
                    f"{base}/api/public/request_kasm",
                    json={
                        **auth_payload,
                        "user_id": free_user_id,
                        "image_id": settings.kasm_firefox_image_id.strip(),
                        "enable_sharing": False,
                        "environment": {"LAUNCH_URL": target_url},
                    },
                )
                if req_resp.status_code != 200:
                    logger.warning("Kasm request_kasm returned HTTP %d", req_resp.status_code)
                    return KasmSessionResult(ok=False, error="kasm_launch_failed")

                data = req_resp.json()
                if data.get("error_message"):
                    err_msg = str(data.get("error_message"))[:200]
                    logger.warning("Kasm request_kasm returned error_message: %s", err_msg)
                    return KasmSessionResult(ok=False, error="kasm_launch_rejected")

                full_url = _build_full_kasm_url(base, str(data.get("kasm_url") or ""))
                if not full_url:
                    logger.warning("Kasm request_kasm returned empty kasm_url")
                    return KasmSessionResult(ok=False, error="kasm_missing_url")

                return KasmSessionResult(
                    ok=True,
                    url=full_url,
                    kasm_id=str(data.get("kasm_id") or ""),
                )
        except Exception as exc:
            logger.warning("Kasm API request failed: %s", type(exc).__name__)
            return KasmSessionResult(ok=False, error="kasm_request_error")
