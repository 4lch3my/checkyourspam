from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import socket
import time
from typing import Mapping
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
AUTO_PRECEDENCE_VALUES = {"bulk", "junk", "auto_reply", "list"}
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def verify_webhook_signature(
    raw_body: bytes,
    timestamp: str | None,
    signature: str | None,
    secret: str,
    max_age_seconds: int = 300,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    """Verify HMAC-SHA256 signature from email-ingest-worker.

    Expected header format:
      X-Webhook-Timestamp: <unix seconds>
      X-Webhook-Signature: sha256=<lowercase hex>
    Signed payload: "<timestamp>." + raw_body
    """
    if not secret:
        return False, "webhook_secret_not_configured"
    if not timestamp or not signature:
        return False, "missing_signature_headers"

    try:
        ts_int = int(timestamp.strip())
    except ValueError:
        return False, "invalid_timestamp"

    current = int(time.time()) if now_ts is None else now_ts
    if abs(current - ts_int) > max_age_seconds:
        return False, "timestamp_out_of_window"

    sig_value = signature.strip()
    if not sig_value.startswith("sha256="):
        return False, "invalid_signature_prefix"
    provided_hex = sig_value[len("sha256=") :].lower()
    if len(provided_hex) != 64:
        return False, "invalid_signature_length"

    signed_payload = f"{timestamp.strip()}.".encode("utf-8") + raw_body
    expected_hex = hmac.new(
        secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(expected_hex, provided_hex):
        return False, "signature_mismatch"

    return True, "ok"


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable unicast IP."""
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


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def validate_url_ssrf(url: str) -> tuple[bool, list[str], str]:
    """Validate URL scheme and resolve DNS to ensure EVERY target IP is public."""
    if not url or CONTROL_CHARS_RE.search(url):
        return False, [], "invalid_url"

    try:
        parts = urlsplit(url)
    except ValueError:
        return False, [], "malformed_url"

    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        return False, [], f"disallowed_scheme:{parts.scheme.lower()}"

    hostname = parts.hostname
    if not hostname:
        return False, [], "missing_hostname"

    # Strip trailing dot and normalize
    host_clean = hostname.rstrip(".").lower()
    if host_clean in {"localhost", "localhost.localdomain"} or host_clean.endswith(
        (".local", ".internal", ".localhost", ".arpa")
    ):
        return False, [], "blocked_hostname"

    if is_ip_literal(host_clean):
        if not is_public_ip(host_clean):
            return False, [], "blocked_private_ip"
        return True, [host_clean], "ok"

    try:
        addr_info = socket.getaddrinfo(
            host_clean, parts.port or (443 if parts.scheme == "https" else 80), proto=socket.IPPROTO_TCP
        )
    except socket.gaierror:
        return False, [], "dns_resolution_failed"
    except Exception:
        return False, [], "dns_error"

    resolved_ips: list[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
        if not is_public_ip(ip_str):
            return False, resolved_ips, f"blocked_resolved_ip:{ip_str}"

    if not resolved_ips:
        return False, [], "no_dns_records"

    return True, resolved_ips, "ok"


def defang_domain(domain: str) -> str:
    if not domain:
        return ""
    return domain.replace(".", "[.]")


def defang_email(addr: str) -> str:
    if not addr or "@" not in addr:
        return addr
    local, _, domain = addr.rpartition("@")
    return f"{local}@{defang_domain(domain)}"


def defang_url(url: str) -> str:
    """Convert a live URL into a non-clickable defanged representation."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.replace("http", "hxxp").replace(".", "[.]")

    scheme = parts.scheme.lower()
    if scheme == "https":
        safe_scheme = "hxxps"
    elif scheme == "http":
        safe_scheme = "hxxp"
    else:
        safe_scheme = scheme

    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        netloc = f"{userinfo}@{defang_domain(hostport)}"
    else:
        netloc = defang_domain(netloc)

    # Also defang dots in path/query only if needed? Keeping host defanged + hxxp scheme
    # guarantees links are non-clickable in email clients and preserves readability.
    return urlunsplit((safe_scheme, netloc, parts.path, parts.query, parts.fragment))


def is_loop_or_auto_email(
    envelope_from: str,
    headers: Mapping[str, str],
    check_address: str = "check@checkyourspam.online",
) -> bool:
    """Detect bounces, self-sent mail, or auto-generated emails to prevent mail loops."""
    from_lower = (envelope_from or "").strip().lower()
    check_domain = check_address.rpartition("@")[2].lower() if "@" in check_address else ""

    if not from_lower or "@" not in from_lower:
        return True
    if from_lower.startswith(("mailer-daemon@", "postmaster@", "noreply@", "no-reply@")):
        return True
    if check_domain and from_lower.endswith(f"@{check_domain}"):
        return True

    # Also handle subdomain replies (e.g. reports@reply.checkyourspam.online)
    if check_domain and from_lower.endswith(f".{check_domain}"):
        return True

    normalized = {k.lower(): (v or "").strip().lower() for k, v in headers.items()}
    auto_submitted = normalized.get("auto-submitted", "")
    if auto_submitted and auto_submitted != "no":
        return True

    precedence = normalized.get("precedence", "")
    if precedence in AUTO_PRECEDENCE_VALUES:
        return True

    if normalized.get("x-autoreply") or normalized.get("x-autorespond"):
        return True

    return False


def check_submitter_authentication(headers: Mapping[str, str]) -> tuple[bool, str]:
    """Verify the outer submitter is not explicitly forged to prevent backscatter replies."""
    combined_parts: list[str] = []
    for key, value in headers.items():
        if key.lower() in {"authentication-results", "arc-authentication-results"}:
            combined_parts.append(str(value))

    if not combined_parts:
        return True, "no_auth_header"

    combined = "\n".join(combined_parts)
    pairs = re.findall(r"\b(spf|dkim|dmarc|arc)=([a-z0-9_-]+)", combined, flags=re.IGNORECASE)
    if not pairs:
        return True, "no_auth_tokens"

    results: dict[str, str] = {}
    for k, v in pairs:
        kl = k.lower()
        vl = v.lower()
        # Keep the strongest positive signal if multiple headers exist
        if results.get(kl) == "pass":
            continue
        results[kl] = vl

    spf = results.get("spf", "none")
    dkim = results.get("dkim", "none")
    dmarc = results.get("dmarc", "none")
    arc = results.get("arc", "none")

    if "pass" in {spf, dkim, dmarc, arc}:
        return True, "authenticated"

    if (spf in {"fail", "softfail"} and dkim != "pass" and dmarc != "pass") or (
        dmarc == "fail" and dkim != "pass" and spf != "pass"
    ):
        return False, "submitter_auth_failed"

    return True, "inconclusive"


def hash_identifier(value: str) -> str:
    """One-way hash for privacy-safe audit logging."""
    return hashlib.sha256((value or "").strip().lower().encode("utf-8")).hexdigest()
