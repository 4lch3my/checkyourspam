from __future__ import annotations

import base64
import hashlib
import io
import logging
import re
import zipfile
from email import message_from_bytes, policy
from email.message import Message
from email.utils import parseaddr
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from app.models import AttachmentInfo, AuthResult, ExtractedLink, ParsedEmail
from app.security import is_public_ip

logger = logging.getLogger("email_analyzer.email_parser")

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
AUTH_PAIR_RE = re.compile(r"\b(spf|dkim|dmarc|arc)=([a-z0-9_-]+)", re.IGNORECASE)
DOMAIN_LIKE_RE = re.compile(
    r"\b(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:/|\b)", re.IGNORECASE
)
META_REFRESH_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s;>]+)", re.IGNORECASE)

FORWARD_MARKERS = (
    "---------- forwarded message ---------",
    "begin forwarded message:",
    "-----original message-----",
    "________________________________",
)
FORWARD_FROM_RE = re.compile(r"^\s*From:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
FORWARD_SUBJECT_RE = re.compile(r"^\s*Subject:\s*(.+)$", re.IGNORECASE | re.MULTILINE)

DANGEROUS_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".ps1",
    ".hta",
    ".iso",
    ".img",
    ".lnk",
    ".msi",
    ".dll",
    ".com",
    ".pif",
    ".html",
    ".htm",
    ".svg",
    ".jar",
    ".wsf",
}

EXPECTED_MAGIC_MAP = {
    ".pdf": {"pdf"},
    ".doc": {"ole2"},
    ".xls": {"ole2"},
    ".ppt": {"ole2"},
    ".docx": {"zip"},
    ".xlsx": {"zip"},
    ".pptx": {"zip"},
    ".docm": {"zip"},
    ".xlsm": {"zip"},
    ".pptm": {"zip"},
    ".zip": {"zip"},
    ".exe": {"pe"},
    ".dll": {"pe"},
    ".scr": {"pe"},
    ".png": {"png"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".gif": {"gif"},
    ".html": {"html"},
    ".htm": {"html"},
}

OFFICE_MACRO_EXTENSIONS = {".doc", ".xls", ".ppt", ".docm", ".xlsm", ".pptm"}


def _clean_url(raw: str) -> str:
    return raw.rstrip(".,;:!?'\"()[]{}<>")


def _extract_domain_from_email(addr: str) -> str:
    if not addr or "@" not in addr:
        return ""
    return addr.rpartition("@")[2].strip().lower().rstrip(">")


def _detect_magic_type(data: bytes) -> str:
    if not data:
        return "empty"
    head = data[:512]
    head_lower = head.lstrip().lower()
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head_lower.startswith((b"<!doctype html", b"<html", b"<script")):
        return "html"
    return "unknown"


def _parse_auth_headers(msg: Message) -> AuthResult:
    auth_headers = msg.get_all("Authentication-Results") or []
    arc_headers = msg.get_all("ARC-Authentication-Results") or []
    combined = "\n".join(str(h) for h in (*auth_headers, *arc_headers))

    result = AuthResult(raw_header=combined[:2000])
    for match in AUTH_PAIR_RE.finditer(combined):
        key = match.group(1).lower()
        val = match.group(2).lower()
        if getattr(result, key) == "none":
            setattr(result, key, val)
    return result


def _parse_received_hops(msg: Message) -> tuple[list[str], str | None]:
    received = [str(h) for h in (msg.get_all("Received") or [])]
    originating_ip: str | None = None
    # Walk oldest -> newest to find first public originating IP
    for hop in reversed(received):
        for ip_match in IPV4_RE.finditer(hop):
            candidate = ip_match.group(1)
            if is_public_ip(candidate):
                originating_ip = candidate
                break
        if originating_ip:
            break
    return [h[:500] for h in received[:10]], originating_ip


def _check_anchor_mismatch(anchor_text: str, href: str) -> bool:
    if not anchor_text:
        return False
    text = anchor_text.strip()
    if len(text) > 200 or "." not in text:
        return False
    try:
        href_host = (urlsplit(href).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not href_host:
        return False

    for match in DOMAIN_LIKE_RE.finditer(text):
        visible = match.group(1).lower().rstrip(".")
        if "." not in visible:
            continue
        # Skip plain sentence endings like "e.g." or abbreviations
        tld = visible.rpartition(".")[2]
        if len(tld) < 2 or not tld.isalpha():
            continue
        if visible == href_host:
            continue
        if href_host.endswith("." + visible) or visible.endswith("." + href_host):
            continue
        return True
    return False


def _extract_links_from_html(html: str) -> tuple[list[ExtractedLink], str]:
    soup = BeautifulSoup(html, "html.parser")
    links: list[ExtractedLink] = []

    for a in soup.find_all("a", href=True):
        href = _clean_url(str(a["href"]).strip())
        if not href.lower().startswith(("http://", "https://")):
            continue
        anchor_text = a.get_text(" ", strip=True)[:200]
        mismatch = _check_anchor_mismatch(anchor_text, href)
        links.append(
            ExtractedLink(
                url=href,
                source="html_href",
                anchor_text=anchor_text,
                anchor_mismatch=mismatch,
            )
        )

    for form in soup.find_all("form", action=True):
        action = _clean_url(str(form["action"]).strip())
        if action.lower().startswith(("http://", "https://")):
            links.append(
                ExtractedLink(url=action, source="html_form", anchor_text="HTML form action")
            )

    for meta in soup.find_all("meta"):
        http_equiv = str(meta.get("http-equiv", "")).lower()
        if http_equiv == "refresh":
            content = str(meta.get("content", ""))
            m = META_REFRESH_RE.search(content)
            if m:
                refresh_url = _clean_url(m.group(1).strip())
                if refresh_url.lower().startswith(("http://", "https://")):
                    links.append(
                        ExtractedLink(
                            url=refresh_url,
                            source="html_href",
                            anchor_text="meta refresh redirect",
                        )
                    )

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    visible_text = soup.get_text("\n", strip=True)
    return links, visible_text


def _extract_qr_urls(data: bytes) -> list[str]:
    """Decode QR codes inside an image safely (with decompression-bomb protection)."""
    try:
        from PIL import Image
        import zxingcpp

        Image.MAX_IMAGE_PIXELS = 25_000_000
        with Image.open(io.BytesIO(data)) as img:
            if img.width > 5000 or img.height > 5000:
                return []
            barcodes = zxingcpp.read_barcodes(img)
    except Exception:
        return []

    found: list[str] = []
    for bc in barcodes:
        text = (bc.text or "").strip()
        for match in URL_RE.finditer(text):
            url = _clean_url(match.group(0))
            if url not in found:
                found.append(url)
    return found


def _extract_pdf_urls(data: bytes) -> list[str]:
    urls: list[str] = []
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        for page in reader.pages[:15]:
            annots = page.get("/Annots") or []
            for annot_ref in annots:
                try:
                    annot = annot_ref.get_object()
                    action = annot.get("/A")
                    if action and "/URI" in action:
                        uri = _clean_url(str(action["/URI"]).strip())
                        if uri.lower().startswith(("http://", "https://")) and uri not in urls:
                            urls.append(uri)
                except Exception:
                    continue
            try:
                page_text = page.extract_text() or ""
                for match in URL_RE.finditer(page_text):
                    uri = _clean_url(match.group(0))
                    if uri not in urls:
                        urls.append(uri)
            except Exception:
                continue
    except Exception as exc:
        logger.debug("PDF link extraction failed: %s", exc)
    return urls[:20]


def _inspect_zip_flags(data: bytes) -> tuple[bool, bool]:
    """Return (is_encrypted, has_vba_macros) for ZIP/OOXML payloads."""
    is_encrypted = False
    has_macros = False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.flag_bits & 0x1:
                    is_encrypted = True
                if info.filename.lower().endswith("vbaproject.bin"):
                    has_macros = True
    except Exception:
        pass
    return is_encrypted, has_macros


def _inspect_office_macros(data: bytes, filename: str) -> bool:
    try:
        from oletools.olevba import VBA_Parser

        parser = VBA_Parser(filename=filename, data=data)
        try:
            return bool(parser.detect_vba_macros())
        finally:
            parser.close()
    except Exception:
        return False


def _inspect_attachment(part: Message) -> tuple[AttachmentInfo, list[str]]:
    filename = part.get_filename() or "unnamed_attachment"
    content_type = (part.get_content_type() or "application/octet-stream").lower()
    payload = part.get_payload(decode=True) or b""
    sha256 = hashlib.sha256(payload).hexdigest()
    detected_type = _detect_magic_type(payload)

    name_lower = filename.lower()
    suffixes = Path(name_lower).suffixes
    ext = suffixes[-1] if suffixes else ""
    warnings: list[str] = []

    is_dangerous_ext = ext in DANGEROUS_EXTENSIONS
    if is_dangerous_ext:
        warnings.append(f"Potentially dangerous attachment extension: {ext}")

    # Double extension check (e.g., invoice.pdf.exe)
    if len(suffixes) >= 2 and suffixes[-1] in DANGEROUS_EXTENSIONS and suffixes[-2] in {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".jpg",
        ".jpeg",
        ".png",
        ".txt",
        ".csv",
    }:
        warnings.append(f"Disguised double extension detected: {filename}")

    expected_types = EXPECTED_MAGIC_MAP.get(ext)
    extension_mismatch = bool(
        expected_types and detected_type != "unknown" and detected_type not in expected_types
    )
    if extension_mismatch:
        warnings.append(
            f"File content ({detected_type}) does not match extension ({ext})"
        )

    is_encrypted = False
    has_macros = False
    extracted_urls: list[str] = []
    qr_urls: list[str] = []

    if detected_type == "zip":
        is_encrypted, zip_macros = _inspect_zip_flags(payload)
        if zip_macros:
            has_macros = True
        if is_encrypted:
            warnings.append("Password-protected / encrypted archive")

    if ext in OFFICE_MACRO_EXTENSIONS or detected_type == "ole2":
        if not has_macros:
            has_macros = _inspect_office_macros(payload, filename)
        if has_macros:
            warnings.append("Office document contains executable VBA macros")

    if detected_type == "pdf" or ext == ".pdf":
        extracted_urls.extend(_extract_pdf_urls(payload))

    if content_type.startswith("image/") or detected_type in {"png", "jpeg", "gif"}:
        qr_urls = _extract_qr_urls(payload)
        extracted_urls.extend(qr_urls)

    info = AttachmentInfo(
        filename=filename,
        content_type=content_type,
        size_bytes=len(payload),
        sha256=sha256,
        detected_type=detected_type,
        extension_mismatch=extension_mismatch,
        is_dangerous_ext=is_dangerous_ext,
        has_macros=has_macros,
        is_encrypted_archive=is_encrypted,
        extracted_urls=extracted_urls[:15],
        warnings=warnings,
    )
    return info, qr_urls


def _find_attached_eml(msg: Message) -> Message | None:
    """Return the first attached message/rfc822 or .eml part if present."""
    for part in msg.walk():
        if part is msg:
            continue
        content_type = (part.get_content_type() or "").lower()
        filename = (part.get_filename() or "").lower()
        disposition = (part.get_content_disposition() or "").lower()

        if content_type == "message/rfc822":
            payload = part.get_payload()
            if isinstance(payload, list) and payload and isinstance(payload[0], Message):
                candidate = payload[0]
                if candidate.keys():
                    return candidate
                cte = (part.get("Content-Transfer-Encoding") or "").strip().lower()
                body = candidate.get_payload()
                if isinstance(body, str) and body.strip():
                    if cte == "base64":
                        try:
                            decoded = base64.b64decode("".join(body.split()))
                            reparsed = message_from_bytes(decoded, policy=policy.default)
                            if reparsed.keys():
                                return reparsed
                        except Exception:
                            pass
                    reparsed = message_from_bytes(
                        body.encode("utf-8", errors="replace"), policy=policy.default
                    )
                    if reparsed.keys():
                        return reparsed
            raw = part.get_payload(decode=True)
            if raw:
                return message_from_bytes(raw, policy=policy.default)
        elif filename.endswith(".eml") and disposition in {"attachment", "inline", ""}:
            raw = part.get_payload(decode=True)
            if raw:
                return message_from_bytes(raw, policy=policy.default)
    return None


def _detect_inline_forward(body_text: str) -> tuple[bool, str, str]:
    lower = body_text.lower()
    marker_pos = -1
    for marker in FORWARD_MARKERS:
        idx = lower.find(marker)
        if idx != -1 and (marker_pos == -1 or idx < marker_pos):
            marker_pos = idx
    if marker_pos == -1:
        return False, "", ""

    snippet = body_text[marker_pos : marker_pos + 1200]
    from_match = FORWARD_FROM_RE.search(snippet)
    subj_match = FORWARD_SUBJECT_RE.search(snippet)
    return (
        True,
        from_match.group(1).strip() if from_match else "",
        subj_match.group(1).strip() if subj_match else "",
    )


def _dedupe_links(links: Iterable[ExtractedLink]) -> list[ExtractedLink]:
    seen: set[str] = set()
    out: list[ExtractedLink] = []
    for link in links:
        key = link.url.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(link)
    return out


# ---------------------------------------------------------------------------
# Smart link prioritization & linkless scam / obfuscation detectors
# ---------------------------------------------------------------------------

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u00ad")
BIDI_CONTROL_CHARS = (
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
)
CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
GREEK_RE = re.compile(r"[\u0370-\u03ff]")
LATIN_RE = re.compile(r"[A-Za-z]")
WORD_RE = re.compile(r"\b\w+\b")

# Require explicit formatting (+country, parens, or 1-8xx toll-free) to avoid dates/order IDs
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?\(?\d{1,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}"
    r"|1[\s.-]?8(?:00|33|44|55|66|77|88)[\s.-]?\d{3}[\s.-]?\d{4}"
    r"|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4})(?!\d)"
)
BTC_BECH32_RE = re.compile(r"\bbc1[a-z0-9]{25,59}\b", re.IGNORECASE)
BTC_LEGACY_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
TRON_USDT_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")

FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "aol.com", "proton.me", "protonmail.com", "icloud.com", "gmx.com",
    "mail.com", "yandex.com",
}
IMPERSONATION_KEYWORDS = (
    "invoice", "billing", "payroll", "payment due", "bank", "account suspended",
    "security alert", "tax", "irs", "hmrc", "customs", "helpdesk", "it support",
    "hr department", "paypal", "microsoft", "apple", "amazon", "dhl", "fedex", "ups",
)

STATIC_ASSET_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".ico", ".woff", ".woff2",
)
SOCIAL_FOOTER_DOMAINS = {
    "facebook.com", "twitter.com", "x.com", "instagram.com", "youtube.com",
    "linkedin.com", "tiktok.com", "pinterest.com", "w3.org", "schema.org",
}
URL_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "rb.gy", "shorturl.at", "cutt.ly", "goo.gl", "tiny.cc",
}
CTA_KEYWORDS = (
    "verify", "login", "log in", "sign in", "confirm", "update", "unlock",
    "invoice", "pay", "track", "download", "document", "review", "claim",
    "reset", "secure", "account",
)
LOW_VALUE_LINK_KEYWORDS = ("unsubscribe", "privacy", "preferences", "terms", "opt-out", "optout")


def detect_unicode_anomalies(text: str) -> list[str]:
    """Detect zero-width obfuscation, Bidi overrides, and mixed-script homoglyph words."""
    if not text:
        return []
    anomalies: list[str] = []

    zw_count = sum(text.count(ch) for ch in ZERO_WIDTH_CHARS)
    if zw_count >= 3:
        anomalies.append(f"Hidden zero-width/invisible characters detected ({zw_count} occurrences)")

    bidi_count = sum(text.count(ch) for ch in BIDI_CONTROL_CHARS)
    if bidi_count > 0:
        anomalies.append(f"Bidi override/isolate control characters detected ({bidi_count} occurrences)")

    mixed_samples: list[str] = []
    for word in WORD_RE.findall(text):
        if len(word) < 3:
            continue
        has_latin = bool(LATIN_RE.search(word))
        has_cyr = bool(CYRILLIC_RE.search(word))
        has_grk = bool(GREEK_RE.search(word))
        if has_latin and (has_cyr or has_grk):
            if word not in mixed_samples:
                mixed_samples.append(word)
            if len(mixed_samples) >= 3:
                break
    if mixed_samples:
        anomalies.append(
            f"Mixed-script homoglyph characters inside word(s): {', '.join(mixed_samples)}"
        )

    return anomalies


def extract_phone_numbers(text: str) -> list[str]:
    """Extract formatted callback phone numbers (toll-free / international), max 5."""
    if not text:
        return []
    found: list[str] = []
    for match in PHONE_RE.finditer(text):
        raw = " ".join(match.group(0).split())
        digits = re.sub(r"\D", "", raw)
        if len(digits) < 10 or len(digits) > 15:
            continue
        if raw not in found:
            found.append(raw)
        if len(found) >= 5:
            break
    return found


def extract_crypto_addresses(text: str) -> list[str]:
    """Extract BTC, ETH, and TRON/USDT wallet addresses, max 5."""
    if not text:
        return []
    found: list[str] = []
    for regex in (BTC_BECH32_RE, ETH_RE, TRON_USDT_RE, BTC_LEGACY_RE):
        for match in regex.finditer(text):
            addr = match.group(0)
            # Filter out all-alpha or all-digit false positives on legacy BTC pattern
            if regex is BTC_LEGACY_RE and (addr.isalpha() or addr.isdigit()):
                continue
            if addr not in found:
                found.append(addr)
            if len(found) >= 5:
                return found
    return found


def detect_free_webmail_impersonation(
    from_display: str, from_domain: str, subject: str
) -> str | None:
    """Flag official/billing/support/brand claims sent from free webmail providers."""
    dom = (from_domain or "").strip().lower()
    if dom not in FREE_WEBMAIL_DOMAINS:
        return None
    combined = f"{from_display or ''} {subject or ''}".lower()
    for kw in IMPERSONATION_KEYWORDS:
        if re.search(rf"\b{re.escape(kw)}\b", combined):
            return kw
    return None


def _host_matches_domain_set(host: str, domain_set: set[str]) -> bool:
    h = (host or "").lower().rstrip(".")
    return any(h == d or h.endswith("." + d) for d in domain_set)


def prioritize_links(links: list[ExtractedLink], max_links: int) -> list[ExtractedLink]:
    """Deduplicate, filter footer/asset noise, and rank the highest-risk links first."""
    deduped = _dedupe_links(links)
    scored: list[tuple[int, int, ExtractedLink]] = []

    for idx, link in enumerate(deduped):
        try:
            parts = urlsplit(link.url)
        except ValueError:
            continue
        host = (parts.hostname or "").lower().rstrip(".")
        path = (parts.path or "").lower()
        anchor_l = (link.anchor_text or "").lower()
        url_l = link.url.lower()

        is_high_signal = link.anchor_mismatch or link.source in {"qr_code", "html_form", "pdf"}

        # Skip static image/font/stylesheet asset URLs unless flagged as high-signal
        if not is_high_signal and any(path.endswith(ext) for ext in STATIC_ASSET_EXTS):
            continue

        # Skip benign social/standards footer icons unless anchor-mismatched or QR-sourced
        if (
            not link.anchor_mismatch
            and link.source not in {"qr_code", "html_form"}
            and _host_matches_domain_set(host, SOCIAL_FOOTER_DOMAINS)
        ):
            continue

        score = 10
        if link.anchor_mismatch:
            score += 100
        if link.source == "qr_code":
            score += 90
        elif link.source == "html_form":
            score += 85
        elif link.source == "pdf":
            score += 75

        if (
            "@" in (parts.netloc or "")
            or "xn--" in host
            or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)
            or _host_matches_domain_set(host, URL_SHORTENER_DOMAINS)
        ):
            score += 70

        if any(kw in anchor_l for kw in CTA_KEYWORDS):
            score += 45

        if any(kw in anchor_l or kw in url_l for kw in LOW_VALUE_LINK_KEYWORDS):
            score -= 30

        scored.append((score, idx, link))

    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored[:max_links]]


def parse_email(raw_bytes: bytes, envelope_from: str) -> ParsedEmail:
    """Parse raw RFC822 bytes into a structured ParsedEmail.

    Prefers an attached .eml (full header forensics); otherwise detects inline forwards.
    """
    outer_msg = message_from_bytes(raw_bytes, policy=policy.default)
    inner_eml = _find_attached_eml(outer_msg)

    if inner_eml is not None:
        target_msg = inner_eml
        analysis_mode = "eml_attachment"
    else:
        target_msg = outer_msg
        analysis_mode = "direct"

    subject = str(target_msg.get("Subject", "") or "")
    from_raw = str(target_msg.get("From", "") or "")
    from_display, from_address = parseaddr(from_raw)
    from_domain = _extract_domain_from_email(from_address)

    reply_to_raw = str(target_msg.get("Reply-To", "") or "")
    _, reply_to_address = parseaddr(reply_to_raw)
    reply_to_domain = _extract_domain_from_email(reply_to_address)

    return_path_raw = str(target_msg.get("Return-Path", "") or "")
    _, return_path_address = parseaddr(return_path_raw)
    return_path_domain = _extract_domain_from_email(return_path_address)

    message_id = str(target_msg.get("Message-ID", "") or "")
    date_header = str(target_msg.get("Date", "") or "")

    auth = _parse_auth_headers(target_msg)
    received_hops, originating_ip = _parse_received_hops(target_msg)

    plain_parts: list[str] = []
    html_parts: list[str] = []
    extracted_links: list[ExtractedLink] = []
    attachments: list[AttachmentInfo] = []
    qr_urls: list[str] = []

    for part in target_msg.walk():
        if part.is_multipart():
            continue
        content_type = (part.get_content_type() or "").lower()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()

        # Check inline images for QR codes even when not marked as attachment
        if content_type.startswith("image/") and disposition != "attachment":
            img_bytes = part.get_payload(decode=True) or b""
            found_qr = _extract_qr_urls(img_bytes)
            for u in found_qr:
                if u not in qr_urls:
                    qr_urls.append(u)
                extracted_links.append(
                    ExtractedLink(url=u, source="qr_code", anchor_text="Embedded QR code")
                )
            continue

        if disposition == "attachment" or filename:
            att_info, att_qr = _inspect_attachment(part)
            attachments.append(att_info)
            for u in att_qr:
                if u not in qr_urls:
                    qr_urls.append(u)
                extracted_links.append(
                    ExtractedLink(
                        url=u,
                        source="qr_code",
                        anchor_text=f"QR code in {att_info.filename}",
                    )
                )
            if att_info.detected_type == "pdf" or att_info.filename.lower().endswith(".pdf"):
                for u in att_info.extracted_urls:
                    extracted_links.append(
                        ExtractedLink(
                            url=u,
                            source="pdf",
                            anchor_text=f"Link in {att_info.filename}",
                        )
                    )
            continue

        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        charset = part.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace")

        if content_type == "text/html":
            html_parts.append(text)
            html_links, visible = _extract_links_from_html(text)
            extracted_links.extend(html_links)
            plain_parts.append(visible)
        elif content_type == "text/plain":
            plain_parts.append(text)

    body_text = "\n\n".join(p.strip() for p in plain_parts if p.strip())
    for match in URL_RE.finditer(body_text):
        extracted_links.append(
            ExtractedLink(url=_clean_url(match.group(0)), source="plain_text")
        )

    header_warnings: list[str] = []

    if analysis_mode == "direct":
        is_fwd, fwd_from, fwd_subject = _detect_inline_forward(body_text)
        if is_fwd:
            analysis_mode = "inline_forward"
            header_warnings.append(
                "Forwarded inline — original sender SPF/DKIM/DMARC headers were stripped by the mail client."
            )
            if fwd_from:
                from_raw = fwd_from
                from_display, from_address = parseaddr(fwd_from)
                from_domain = _extract_domain_from_email(from_address)
            if fwd_subject:
                subject = fwd_subject

    if analysis_mode == "eml_attachment":
        if reply_to_domain and from_domain and reply_to_domain != from_domain:
            header_warnings.append(
                f"Reply-To domain ({reply_to_domain}) differs from From domain ({from_domain})."
            )
        if return_path_domain and from_domain and return_path_domain != from_domain:
            header_warnings.append(
                f"Return-Path domain ({return_path_domain}) differs from From domain ({from_domain})."
            )
        if auth.spf in {"fail", "softfail"}:
            header_warnings.append(f"SPF authentication {auth.spf.upper()}.")
        if auth.dmarc == "fail":
            header_warnings.append("DMARC authentication FAIL.")
        if auth.dkim == "fail":
            header_warnings.append("DKIM signature verification FAIL.")

    unicode_anomalies = detect_unicode_anomalies(f"{subject}\n{from_display}\n{body_text}")
    phone_numbers = extract_phone_numbers(body_text)
    crypto_addresses = extract_crypto_addresses(body_text)
    free_webmail_impersonation = detect_free_webmail_impersonation(
        from_display, from_domain, subject
    )

    return ParsedEmail(
        analysis_mode=analysis_mode,  # type: ignore[arg-type]
        submitter_email=envelope_from,
        subject=subject[:300],
        from_raw=from_raw[:300],
        from_display=from_display[:200],
        from_address=from_address[:254],
        from_domain=from_domain[:254],
        reply_to_address=reply_to_address[:254],
        reply_to_domain=reply_to_domain[:254],
        return_path_address=return_path_address[:254],
        return_path_domain=return_path_domain[:254],
        message_id=message_id[:300],
        date_header=date_header[:120],
        originating_ip=originating_ip,
        received_hops=received_hops,
        auth=auth,
        body_text=body_text[:12000],
        links=_dedupe_links(extracted_links),
        qr_urls=qr_urls,
        attachments=attachments,
        header_warnings=header_warnings,
        phone_numbers=phone_numbers,
        crypto_addresses=crypto_addresses,
        unicode_anomalies=unicode_anomalies,
        free_webmail_impersonation=free_webmail_impersonation,
    )
