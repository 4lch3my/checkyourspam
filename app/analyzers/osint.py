from __future__ import annotations

import csv
import io
import logging
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import Settings
from app.models import AbuseIPScore, OSINTResult, ParsedEmail, URLAnalysis
from app.security import is_public_ip
from app.storage import Storage

logger = logging.getLogger("email_analyzer.osint")

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
URLHAUS_V2_EXPORT_TEMPLATE = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"


def _normalize_url(url: str) -> tuple[str, str]:
    cleaned = (url or "").strip()
    try:
        parts = urlsplit(cleaned)
        host = (parts.hostname or "").lower().rstrip(".")
        return cleaned.rstrip("/"), host
    except ValueError:
        return cleaned, ""


async def sync_openphish_feed(storage: Storage) -> int:
    """Download the OpenPhish community feed (non-commercial) into local SQLite."""
    try:
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
            resp = await client.get(OPENPHISH_FEED_URL)
            if resp.status_code != 200:
                logger.warning("OpenPhish feed returned HTTP %d", resp.status_code)
                return 0
            entries: list[tuple[str, str]] = []
            for line in resp.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                norm_url, host = _normalize_url(line)
                if host:
                    entries.append((norm_url, host))
            return await storage.replace_feed("openphish", entries)
    except Exception as exc:
        logger.warning("Failed to sync OpenPhish feed: %s", exc)
        return 0


def parse_urlhaus_csv(text: str) -> list[tuple[str, str]]:
    """Parse URLhaus v2 CSV export rows into deduplicated (normalized_url, host) pairs."""
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []
    data_lines = [
        line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")
    ]
    for row in csv.reader(io.StringIO("\n".join(data_lines))):
        if not row:
            continue
        candidate = ""
        if len(row) >= 3:
            candidate = row[2].strip()
        elif len(row) == 1 and row[0].strip().startswith(("http://", "https://")):
            candidate = row[0].strip()
        if not candidate.startswith(("http://", "https://")):
            continue
        norm_url, host = _normalize_url(candidate)
        if host and norm_url not in seen:
            seen.add(norm_url)
            entries.append((norm_url, host))
    return entries


async def sync_urlhaus_feed(storage: Storage, auth_key: str = "") -> int:
    """Download the URLhaus (abuse.ch, CC0) v2 CSV feed using a free Auth-Key."""
    key = (auth_key or "").strip()
    if not key:
        logger.info("URLHAUS_AUTH_KEY not set; skipping URLhaus v2 feed sync.")
        return 0

    export_url = URLHAUS_V2_EXPORT_TEMPLATE.format(auth_key=key)
    try:
        async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
            resp = await client.get(export_url)
            if resp.status_code != 200:
                logger.warning("URLhaus v2 feed returned HTTP %d", resp.status_code)
                return 0
            entries = parse_urlhaus_csv(resp.text)
            return await storage.replace_feed("urlhaus", entries)
    except Exception as exc:
        logger.warning("Failed to sync URLhaus v2 feed: %s", type(exc).__name__)
        return 0


async def check_google_safe_browsing(
    urls: list[str],
    api_key: str,
    storage: Storage,
    cache_ttl_seconds: int = 21600,
) -> dict[str, list[str]]:
    """Query Google Safe Browsing Lookup API v4 (free for non-commercial use)."""
    if not api_key or not urls:
        return {}

    matches: dict[str, list[str]] = {}
    uncached: list[str] = []

    for url in urls:
        cached = await storage.get_cache(f"gsb:{url}")
        if cached is not None:
            if cached:
                matches[url] = list(cached)
        else:
            uncached.append(url)

    if not uncached:
        return matches

    payload = {
        "client": {"clientId": "checkyourspam-online", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in uncached],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                SAFE_BROWSING_URL, params={"key": api_key}, json=payload
            )
            if resp.status_code != 200:
                logger.warning("Google Safe Browsing returned HTTP %d", resp.status_code)
                return matches
            data: dict[str, Any] = resp.json()
            found_by_url: dict[str, list[str]] = {u: [] for u in uncached}
            for item in data.get("matches", []):
                hit_url = item.get("threat", {}).get("url")
                threat_type = item.get("threatType")
                if hit_url and threat_type:
                    found_by_url.setdefault(hit_url, []).append(str(threat_type))

            for u, threats in found_by_url.items():
                deduped = sorted(set(threats))
                await storage.set_cache(f"gsb:{u}", deduped, cache_ttl_seconds)
                if deduped:
                    matches[u] = deduped
    except Exception as exc:
        logger.warning("Google Safe Browsing lookup failed: %s", exc)

    return matches


async def check_urlhaus_api(
    url: str,
    auth_key: str,
    storage: Storage,
    cache_ttl_seconds: int = 21600,
) -> bool:
    """Optional live URLhaus API lookup when URLHAUS_AUTH_KEY is configured."""
    if not auth_key:
        return False
    cache_key = f"urlhaus_api:{url}"
    cached = await storage.get_cache(cache_key)
    if cached is not None:
        return bool(cached)

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                URLHAUS_API_URL,
                headers={"Auth-Key": auth_key},
                data={"url": url},
            )
            if resp.status_code == 200:
                status = str(resp.json().get("query_status", "")).lower()
                is_hit = status == "ok"
                await storage.set_cache(cache_key, is_hit, cache_ttl_seconds)
                return is_hit
    except Exception as exc:
        logger.debug("URLhaus API check failed for %s: %s", url, exc)
    return False


async def check_abuseipdb(
    ips: list[str],
    api_key: str,
    storage: Storage,
    cache_ttl_seconds: int = 86400,
) -> dict[str, AbuseIPScore]:
    """Check up to 3 unique public IPs against AbuseIPDB v2 free tier."""
    if not api_key or not ips:
        return {}

    scores: dict[str, AbuseIPScore] = {}
    unique_public = []
    for ip in ips:
        if ip and is_public_ip(ip) and ip not in unique_public:
            unique_public.append(ip)
        if len(unique_public) >= 3:
            break

    for ip in unique_public:
        cache_key = f"abuseipdb:{ip}"
        cached = await storage.get_cache(cache_key)
        if isinstance(cached, dict):
            scores[ip] = AbuseIPScore.model_validate(cached)
            continue

        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    ABUSEIPDB_URL,
                    headers={"Key": api_key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = AbuseIPScore(
                        ip=ip,
                        abuse_confidence_score=int(data.get("abuseConfidenceScore", 0)),
                        total_reports=int(data.get("totalReports", 0)),
                        country_code=str(data.get("countryCode") or ""),
                        isp=str(data.get("isp") or "")[:120],
                        domain=str(data.get("domain") or "")[:120],
                    )
                    scores[ip] = score
                    await storage.set_cache(cache_key, score.model_dump(), cache_ttl_seconds)
                else:
                    logger.warning("AbuseIPDB returned HTTP %d for %s", resp.status_code, ip)
        except Exception as exc:
            logger.warning("AbuseIPDB check failed for %s: %s", ip, exc)

    return scores


async def run_osint_checks(
    parsed: ParsedEmail,
    url_analyses: list[URLAnalysis],
    storage: Storage,
    settings: Settings,
) -> OSINTResult:
    """Run all non-commercial threat-intel checks and annotate URLAnalysis items in place."""
    urls_to_check: list[str] = []
    for ua in url_analyses:
        for u in (ua.original_url, ua.final_url):
            if u and u not in urls_to_check:
                urls_to_check.append(u)

    # 1. Local feed matches (OpenPhish + URLhaus)
    openphish_hits: list[str] = []
    urlhaus_hits: list[str] = []

    for ua in url_analyses:
        for candidate in (ua.original_url, ua.final_url):
            norm_url, host = _normalize_url(candidate)
            if not host:
                continue
            sources = await storage.lookup_threat_feed(norm_url, host)
            if "openphish" in sources:
                ua.openphish_match = True
                if candidate not in openphish_hits:
                    openphish_hits.append(candidate)
            if "urlhaus" in sources:
                ua.urlhaus_match = True
                if candidate not in urlhaus_hits:
                    urlhaus_hits.append(candidate)

        if not ua.urlhaus_match and settings.urlhaus_auth_key:
            hit = await check_urlhaus_api(
                ua.final_url or ua.original_url,
                settings.urlhaus_auth_key,
                storage,
                settings.threat_intel_cache_ttl_seconds,
            )
            if hit:
                ua.urlhaus_match = True
                urlhaus_hits.append(ua.final_url or ua.original_url)

    # 2. Google Safe Browsing batch lookup
    gsb_matches = await check_google_safe_browsing(
        urls_to_check,
        settings.google_safe_browsing_key,
        storage,
        settings.threat_intel_cache_ttl_seconds,
    )
    for ua in url_analyses:
        threats: list[str] = []
        for u in (ua.original_url, ua.final_url):
            threats.extend(gsb_matches.get(u, []))
        ua.safe_browsing_threats = sorted(set(threats))

    # 3. AbuseIPDB for sender originating IP + landing IPs
    ips_to_check: list[str] = []
    if parsed.originating_ip:
        ips_to_check.append(parsed.originating_ip)
    for ua in url_analyses:
        if ua.domain_intel:
            ips_to_check.extend(ua.domain_intel.resolved_ips[:1])

    abuse_scores = await check_abuseipdb(
        ips_to_check,
        settings.abuseipdb_api_key,
        storage,
        settings.abuseipdb_cache_ttl_seconds,
    )

    return OSINTResult(
        safe_browsing_matches=gsb_matches,
        openphish_match=openphish_hits,
        urlhaus_match=urlhaus_hits,
        abuseipdb_scores=abuse_scores,
    )
