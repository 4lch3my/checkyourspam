from __future__ import annotations

import asyncio
import logging
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import dns.asyncresolver
import httpx
import tldextract

from app.models import DomainIntel, ExtractedLink, URLAnalysis
from app.security import defang_url, is_ip_literal, validate_url_ssrf
from app.storage import Storage

logger = logging.getLogger("email_analyzer.url_analyzer")

META_REFRESH_URL_RE = re.compile(
    r"<meta[^>]+http-equiv=['\"]?refresh['\"]?[^>]+content=['\"][^'\"]*url=([^'\"\s;>]+)",
    re.IGNORECASE,
)

# High-value brands commonly impersonated in phishing & scam campaigns
IMPERSONATED_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypalobjects.com"},
    "microsoft": {"microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "sharepoint.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "gmail.com", "googleusercontent.com", "googleapis.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "amazon.it", "amzn.to"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "barclays": {"barclays.co.uk", "barclays.com"},
    "revolut": {"revolut.com"},
    "wise": {"wise.com", "transferwise.com"},
    "stripe": {"stripe.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "dropbox": {"dropbox.com"},
    "meta": {"meta.com", "facebook.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "kraken": {"kraken.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "github": {"github.com"},
    "irs": {"irs.gov"},
    "hmrc": {"gov.uk"},
    "royalmail": {"royalmail.com"},
    "dpd": {"dpd.com", "dpd.co.uk", "dpd.de"},
}


def _normalize_confusables(text: str) -> str:
    """Normalize common visual lookalike substitutions (e.g. paypa1 -> paypal, rnicrosoft -> microsoft)."""
    s = text.lower()
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    table = str.maketrans(
        {
            "0": "o",
            "1": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "8": "b",
            "@": "a",
        }
    )
    return s.translate(table)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def detect_lookalike_brand(host: str, registered_domain: str) -> str | None:
    """Return the brand name if host appears to impersonate a major brand."""
    host_l = (host or "").lower().rstrip(".")
    reg_l = (registered_domain or host_l).lower().rstrip(".")
    if not host_l or is_ip_literal(host_l):
        return None

    # Check if exact legitimate domain for any brand
    for official_domains in IMPERSONATED_BRANDS.values():
        if reg_l in official_domains:
            return None

    # Extract SLD label (e.g., 'paypa1-verify' from 'paypa1-verify.xyz')
    sld = reg_l.split(".", 1)[0]
    norm_host = _normalize_confusables(host_l)
    norm_sld = _normalize_confusables(sld)
    # Also collapse hyphens for checks like "pay-pal-login"
    sld_tokens = [t for t in re.split(r"[-_]", norm_sld) if t]
    host_labels = norm_host.split(".")

    for brand, official_domains in IMPERSONATED_BRANDS.items():
        if reg_l in official_domains:
            continue
        # Brand appears verbatim inside subdomain or hyphenated registered domain
        if len(brand) >= 4 and (
            brand in sld_tokens
            or (brand in norm_sld and norm_sld != brand)
            or any(brand in label for label in host_labels[:-2])
        ):
            return brand

        # Typosquatting distance on main SLD (skip very short brand names like ups/irs/dpd)
        if len(brand) >= 5:
            max_dist = 1 if len(brand) <= 6 else 2
            if _levenshtein(norm_sld, brand) <= max_dist:
                return brand
            for tok in sld_tokens:
                if len(tok) >= len(brand) - 1 and _levenshtein(tok, brand) <= 1:
                    return brand

    return None


def detect_display_name_brand_spoof(display_name: str, from_domain: str) -> str | None:
    """Flag display names claiming to be a major brand sent from an unrelated domain."""
    if not display_name or not from_domain:
        return None
    disp_norm = _normalize_confusables(display_name)
    dom_l = from_domain.lower().rstrip(".")
    for brand, official_domains in IMPERSONATED_BRANDS.items():
        if len(brand) < 4:
            continue
        if re.search(rf"\b{re.escape(brand)}\b", disp_norm):
            if not any(dom_l == od or dom_l.endswith("." + od) for od in official_domains):
                return brand
    return None


def _build_extractor(cache_dir: Path | None) -> tldextract.TLDExtract:
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        return tldextract.TLDExtract(
            cache_dir=str(cache_dir), fallback_to_snapshot=True, suffix_list_urls=()
        )
    return tldextract.TLDExtract(fallback_to_snapshot=True, suffix_list_urls=())


def _parse_iso_datetime(value: str | None) -> tuple[str | None, int | None]:
    if not value:
        return None, None
    try:
        cleaned = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age = max(0, (datetime.now(timezone.utc) - dt).days)
        return dt.strftime("%Y-%m-%d"), age
    except Exception:
        return value, None


async def _fetch_rdap(
    registered_domain: str,
    storage: Storage | None,
    cache_ttl_seconds: int,
) -> tuple[str | None, int | None, str | None]:
    if not registered_domain or is_ip_literal(registered_domain):
        return None, None, None

    cache_key = f"rdap:{registered_domain.lower()}"
    if storage is not None:
        cached = await storage.get_cache(cache_key)
        if isinstance(cached, dict):
            return cached.get("created_at"), cached.get("age_days"), cached.get("registrar")

    created_at: str | None = None
    age_days: int | None = None
    registrar: str | None = None

    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=True) as client:
            resp = await client.get(
                f"https://rdap.org/domain/{registered_domain}",
                headers={"Accept": "application/rdap+json"},
            )
            if resp.status_code == 200:
                data: dict[str, Any] = resp.json()
                for event in data.get("events", []):
                    if event.get("eventAction") == "registration":
                        created_at, age_days = _parse_iso_datetime(event.get("eventDate"))
                        break
                for entity in data.get("entities", []):
                    if "registrar" in (entity.get("roles") or []):
                        vcard = entity.get("vcardArray")
                        if isinstance(vcard, list) and len(vcard) >= 2:
                            for entry in vcard[1]:
                                if isinstance(entry, list) and entry and entry[0] == "fn":
                                    registrar = str(entry[3])[:120]
                                    break
                        break
    except Exception as exc:
        logger.debug("RDAP lookup failed for %s: %s", registered_domain, exc)
        return None, None, None

    if storage is not None and (created_at or registrar):
        await storage.set_cache(
            cache_key,
            {"created_at": created_at, "age_days": age_days, "registrar": registrar},
            cache_ttl_seconds,
        )
    return created_at, age_days, registrar


async def _lookup_dns(domain: str) -> tuple[bool, bool, bool]:
    """Return (has_mx, has_spf, has_dmarc) for a domain."""
    has_mx = False
    has_spf = False
    has_dmarc = False
    if not domain or is_ip_literal(domain):
        return has_mx, has_spf, has_dmarc

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 4.0

    async def _query(name: str, rtype: str) -> list[str]:
        try:
            answers = await resolver.resolve(name, rtype)
            return [str(r) for r in answers]
        except Exception:
            return []

    mx_ans, txt_ans, dmarc_ans = await asyncio.gather(
        _query(domain, "MX"),
        _query(domain, "TXT"),
        _query(f"_dmarc.{domain}", "TXT"),
    )
    has_mx = bool(mx_ans)
    has_spf = any("v=spf1" in t.lower() for t in txt_ans)
    has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc_ans)
    return has_mx, has_spf, has_dmarc


def _inspect_tls_sync(host: str, port: int = 443) -> tuple[str | None, str | None, int | None, str | None]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return None, None, None, "no_certificate"
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
                not_before_raw = cert.get("notBefore")
                not_before = None
                age_days = None
                if not_before_raw:
                    dt = datetime.strptime(not_before_raw, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    not_before = dt.strftime("%Y-%m-%d")
                    age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                return str(issuer) if issuer else None, not_before, age_days, None
    except Exception as exc:
        return None, None, None, str(exc)[:180]


async def _unwrap_redirects(
    start_url: str,
    timeout_seconds: float,
    max_hops: int,
) -> tuple[list[str], int | None, list[str], str | None]:
    """Safely follow HTTP redirects hop-by-hop with SSRF DNS checks before EVERY request."""
    chain: list[str] = [start_url]
    current = start_url
    status_code: int | None = None
    last_ips: list[str] = []

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Range": "bytes=0-32768",
    }

    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout_seconds,
        verify=True,
    ) as client:
        for _ in range(max_hops):
            ok, resolved_ips, reason = await asyncio.to_thread(validate_url_ssrf, current)
            if not ok:
                return chain, status_code, last_ips, f"ssrf_blocked:{reason}"
            last_ips = resolved_ips

            try:
                resp = await client.get(current, headers=headers)
            except httpx.ConnectError as exc:
                return chain, status_code, last_ips, f"connect_error:{str(exc)[:120]}"
            except Exception as exc:
                return chain, status_code, last_ips, f"fetch_error:{str(exc)[:120]}"

            status_code = resp.status_code
            if resp.status_code in {301, 302, 303, 307, 308}:
                location = resp.headers.get("location")
                if not location:
                    break
                next_url = urljoin(current, location.strip())
                if next_url in chain:
                    break
                chain.append(next_url)
                current = next_url
                continue

            # Check small HTML responses for meta-refresh redirect
            ctype = resp.headers.get("content-type", "").lower()
            if "html" in ctype and resp.text:
                m = META_REFRESH_URL_RE.search(resp.text[:8192])
                if m:
                    next_url = urljoin(current, m.group(1).strip())
                    if next_url.lower().startswith(("http://", "https://")) and next_url not in chain:
                        chain.append(next_url)
                        current = next_url
                        continue
            break

    return chain, status_code, last_ips, None


async def analyze_url(
    link: ExtractedLink,
    storage: Storage | None = None,
    enable_network: bool = True,
    cache_ttl_seconds: int = 86400,
    timeout_seconds: float = 8.0,
    max_hops: int = 8,
    tldextract_cache_dir: Path | None = None,
) -> URLAnalysis:
    """Analyze a single URL: redirect unwrapping, SSRF validation, RDAP, DNS, TLS, lookalikes."""
    original = link.url.strip()
    parts = urlsplit(original)
    has_creds = bool(parts.username or parts.password or "@" in (parts.netloc or ""))

    if enable_network:
        chain, status_code, resolved_ips, error = await _unwrap_redirects(
            original, timeout_seconds=timeout_seconds, max_hops=max_hops
        )
    else:
        chain, status_code, resolved_ips, error = [original], None, [], None

    final_url = chain[-1]
    final_parts = urlsplit(final_url)
    host = (final_parts.hostname or "").lower().rstrip(".")
    ip_lit = is_ip_literal(host)

    extractor = _build_extractor(tldextract_cache_dir)
    ext = extractor(host) if host and not ip_lit else None
    registered_domain = (
        f"{ext.domain}.{ext.suffix}".lower()
        if ext and ext.domain and ext.suffix
        else host
    )
    is_punycode = "xn--" in host
    lookalike_brand = detect_lookalike_brand(host, registered_domain)

    created_at = age_days = registrar = None
    has_mx = has_spf = has_dmarc = False
    tls_issuer = tls_not_before = tls_error = None
    tls_age_days = None

    if enable_network and host and not ip_lit and not (error and error.startswith("ssrf_blocked")):
        rdap_res, dns_res = await asyncio.gather(
            _fetch_rdap(registered_domain, storage, cache_ttl_seconds),
            _lookup_dns(registered_domain),
        )
        created_at, age_days, registrar = rdap_res
        has_mx, has_spf, has_dmarc = dns_res

        if final_parts.scheme.lower() == "https":
            tls_issuer, tls_not_before, tls_age_days, tls_error = await asyncio.to_thread(
                _inspect_tls_sync, host, final_parts.port or 443
            )

    domain_intel = DomainIntel(
        domain=host,
        registered_domain=registered_domain,
        is_punycode=is_punycode,
        lookalike_brand=lookalike_brand,
        created_at=created_at,
        age_days=age_days,
        registrar=registrar,
        has_mx=has_mx,
        has_spf=has_spf,
        has_dmarc=has_dmarc,
        resolved_ips=resolved_ips,
        tls_issuer=tls_issuer,
        tls_not_before=tls_not_before,
        tls_age_days=tls_age_days,
        tls_error=tls_error,
    )

    return URLAnalysis(
        original_url=original,
        defanged_original=defang_url(original),
        final_url=final_url,
        defanged_final=defang_url(final_url),
        redirect_chain=chain,
        defanged_chain=[defang_url(u) for u in chain],
        status_code=status_code,
        source=link.source,
        anchor_text=link.anchor_text,
        anchor_mismatch=link.anchor_mismatch,
        has_credentials_in_url=has_creds or bool(final_parts.username or final_parts.password),
        is_ip_literal=ip_lit,
        domain_intel=domain_intel,
        error=error,
    )
