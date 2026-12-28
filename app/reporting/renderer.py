from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.models import AnalysisReport
from app.security import defang_email

TEMPLATES_DIR = Path(__file__).parent / "templates"

_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _verdict_style(verdict: str) -> dict[str, str]:
    if verdict == "HIGH_RISK":
        return {
            "dot": "#dc2626",
            "text": "#991b1b",
            "border": "#fecaca",
            "bg": "#fef2f2",
            "short_label": "High Risk",
        }
    if verdict == "SUSPICIOUS":
        return {
            "dot": "#d97706",
            "text": "#92400e",
            "border": "#fde68a",
            "bg": "#fffbeb",
            "short_label": "Caution",
        }
    return {
        "dot": "#059669",
        "text": "#065f46",
        "border": "#a7f3d0",
        "bg": "#ecfdf5",
        "short_label": "Low Risk",
    }


def _build_card_numbers(has_screenshots: bool) -> dict[str, str]:
    n = 1
    nums: dict[str, str] = {}
    for key in ("actions", "findings"):
        nums[key] = f"No. {n:02d}"
        n += 1
    if has_screenshots:
        nums["preview"] = f"No. {n:02d}"
        n += 1
    else:
        nums["preview"] = ""
    for key in ("headers", "links", "osint"):
        nums[key] = f"No. {n:02d}"
        n += 1
    return nums


def render_report_emails(
    report: AnalysisReport,
) -> tuple[str, str, str, bytes, list[dict[str, str]]]:
    """Render dual-audience HTML, plain-text, JSON attachment, and inline CID images."""
    style = _verdict_style(report.verdict)

    screenshot_items: list[dict[str, Any]] = []
    inline_images: list[dict[str, str]] = []
    idx = 0
    for ua in report.url_analyses:
        if ua.screenshot and ua.screenshot.image_b64:
            idx += 1
            cid = f"preview-{idx}"
            ext = "jpg" if "jpeg" in (ua.screenshot.mime_type or "") else "png"
            screenshot_items.append(
                {
                    "cid": cid,
                    "title": ua.screenshot.page_title,
                    "defanged_url": ua.defanged_final,
                    "has_password_form": ua.screenshot.has_password_form,
                }
            )
            inline_images.append(
                {
                    "cid": cid,
                    "filename": f"preview-{idx}.{ext}",
                    "content_type": ua.screenshot.mime_type or "image/jpeg",
                    "content_b64": ua.screenshot.image_b64,
                }
            )

    defanged_from = defang_email(report.email.from_address) if report.email.from_address else ""
    if report.email.from_display and defanged_from:
        defanged_from = f"{report.email.from_display} <{defanged_from}>"
    elif not defanged_from and report.email.from_raw:
        defanged_from = report.email.from_raw

    context = {
        "report": report,
        "style": style,
        "card_nums": _build_card_numbers(bool(screenshot_items)),
        "screenshot_items": screenshot_items,
        "defanged_from": defanged_from,
        "defanged_reply_to": defang_email(report.email.reply_to_address),
        "defanged_return_path": defang_email(report.email.return_path_address),
    }

    html_body = _jinja_env.get_template("report.html.j2").render(**context)
    text_body = _jinja_env.get_template("report.txt.j2").render(**context)

    # Strip large base64 screenshot payloads from the attached JSON report
    json_payload = report.model_dump()
    for ua_dict in json_payload.get("url_analyses", []):
        if ua_dict.get("screenshot"):
            ua_dict["screenshot"]["image_b64"] = None
    json_bytes = json.dumps(json_payload, indent=2).encode("utf-8")

    subject_snippet = (report.email.subject or "Submitted Email")[:60].replace("\r", " ").replace("\n", " ")
    subject = f"{style['short_label']} ({report.risk_score}/100) — {subject_snippet}"
    return subject, html_body, text_body, json_bytes, inline_images
