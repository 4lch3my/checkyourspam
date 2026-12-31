# checkyourSPAM Email Analyzer (`checkyourspam.online`)

A source-available, self-hosted, **free, non-commercial** email scam & phishing analyzer. Anyone can forward a suspicious email (regular forward, or **as an `.eml` attachment** for full original header checks) to **`check@checkyourspam.online`** and receive a dual-audience, light-theme safety report in their inbox:

- **Non-technical summary (top half):** Clear verdict (`Low Risk`, `Caution`, or `High Risk`), score (`0–100`), plain-English explanation, action checklist, and safe sandboxed link screenshots. Automatically replies in the language of the submitted email.
- **Technical forensics (bottom half):** SPF/DKIM/DMARC/ARC results, defanged redirect chains, RDAP/DNS/TLS metadata, OSINT threat-feed hits, static attachment triage (magic bytes, macros, PDF URLs, SHA-256), Unicode/homoglyph and form-exfiltration findings, copy-paste IOCs, plus an attached `analysis-report.json`.

---

## How It Works (Architecture)

```text
Sender -> check@checkyourspam.online
       -> Cloudflare Email Routing -> email-ingest-worker (HMAC-SHA256 signed)
       -> Cloudflare Tunnel (ingest.<your-domain>/webhook/email)
       -> [Ubuntu Docker Compose — zero exposed host web/mail ports]
            ├── cloudflared   (inbound tunnel only)
            ├── api           (FastAPI webhook, HMAC, loop & backscatter guard, SQLite quotas, web UI)
            ├── redis         (ARQ job queue)
            ├── worker        (parsers, URL unpacker, RDAP/DNS/TLS, OSINT, scoring, Gemini AI, Resend)
            └── renderer      (isolated read-only Playwright Chromium sandbox)
       -> Resend (reports@reply.checkyourspam.online) -> Threaded reply w/ inline screenshots & JSON
```

---

## What Happens in the Background (Auditable Pipeline)

Every stage below is publicly readable so users can verify exactly how submitted emails are handled:

| Stage | Source Files | What It Does |
| :--- | :--- | :--- |
| **Inbound guardrails** | `app/main.py`, `app/security.py`, `app/storage.py` | Verifies HMAC-SHA256 webhook signature with a 300-second replay window, drops loops/auto-replies, checks submitter SPF/DKIM authentication to prevent backscatter abuse, and enforces SQLite daily quotas (`5/sender/day`, `90/day` global). |
| **Email & attachment parsing** | `app/analyzers/email_parser.py` | Unwraps attached `.eml` files (including base64-encoded `message/rfc822`), detects inline forwards, extracts SPF/DKIM/DMARC/ARC headers and `Received` hops, catches HTML/anchor mismatches, decodes QR codes ("quishing"), prioritizes high-signal links, inspects attachments statically (magic-byte mismatch, double extensions, VBA macros, encrypted ZIPs, PDF URLs, SHA-256), and flags Unicode anomalies (zero-width, Bidi overrides, mixed scripts), callback phone numbers, crypto wallet addresses, and free-webmail impersonation. |
| **URL & infrastructure checks** | `app/analyzers/url_analyzer.py` | Follows link shorteners and redirect chains hop-by-hop with strict SSRF blocking, detects Punycode/IDN and lookalike brands, queries cached RDAP domain age (24h TTL), checks DNS (`MX`, `SPF`, `DMARC`), and inspects TLS certificate issuer and age. |
| **Threat intelligence (OSINT)** | `app/analyzers/osint.py` | Matches URLs against locally synced OpenPhish community and URLhaus (`abuse.ch`, CC0) feeds (refreshed every 6 hours), Google Safe Browsing Lookup API v4 (6h cache), and AbuseIPDB v2 sender/host IP reputation (24h cache). |
| **Isolated browser sandbox** | `renderer/server.py`, `app/analyzers/screenshot_client.py` | Opens prioritized destinations in a hardened, non-root, read-only Playwright Chromium container (`cap_drop: ALL`, `no-new-privileges`, `tmpfs /tmp`, downloads disabled, route-level SSRF blocking). Captures safe screenshots and detects password fields as well as cross-domain `<form action>` or webhook exfiltration targets (e.g., Telegram Bot API, Discord webhooks, `webhook.site`, `formsubmit.co`, `getform.io`, `pipedream.net`). |
| **Scoring & multimodal AI** | `app/analyzers/scoring.py`, `app/analyzers/ai_analyst.py` | Computes a deterministic weighted risk score (confirmed threat-intel hits enforce a floor of `>= 80`), then runs multimodal review of headers, text, and screenshots via the official `google-genai` Interactions API (`store=False`, structured Pydantic output) with automatic model failover (`gemini-3.8-flash` → `gemini-3.5-flash-lite` → `gemini-3.1-flash-lite`) and deterministic fallback if AI is unavailable. |
| **Report rendering & delivery** | `app/reporting/renderer.py`, `app/reporting/mailer.py`, `app/reporting/templates/` | Renders light-theme HTML and plain-text reports with defanged URLs/IOCs (`hxxps://`, `[.]`) and Jinja2 autoescaping, attaches inline CID screenshots and `analysis-report.json`, and sends a threaded reply (`In-Reply-To` / `References`) via Resend. |
| **Web interface & stats** | `app/main.py`, `app/templates/landing.html` | Serves the landing page, `/favicon.svg`, and `/api/stats` (60s-cached anonymized 30-day rolling counts from `audit_log`). Zero cookies, ads, or analytics scripts. |
| **Discord monitoring (optional)** | `app/reporting/discord_notifier.py` | Sends zero-PII webhook embeds for processed/failed jobs, deduplicated quota warnings & limits, and a daily server health summary (services, 24h volume, threat-feed counts, disk/RAM/load). |

---

## Privacy & Data Retention

- **Immediate cleanup:** Raw submitted `.eml` files written to `/data/spool` are deleted in a `finally:` block right after analysis finishes (`app/worker.py`). An hourly cleanup task also removes any stale spool or expired cache records.
- **Anonymized database logs:** SQLite `audit_log` stores only a job ID, one-way **SHA-256 hash** of the sender address, timestamp, status, verdict, numeric risk score, and processing time. No email bodies, subjects, or screenshots are persisted long-term.
- **AI opt-out of storage:** Gemini Interactions API requests explicitly pass `store=False`.
- **Third-party lookups:** Outbound checks only query what is needed for analysis: URLs/domains to Google Safe Browsing and RDAP, sender/host IPs to AbuseIPDB, analysis context + screenshots to Gemini, and the final generated reply email to Resend.
- **No tracking:** The public website uses zero cookies, analytics, or third-party tracking scripts.
- **Zero exposed web/mail ports:** The Ubuntu host exposes only SSH; inbound HTTPS reaches `api:8000` exclusively over Cloudflare Tunnel.

*(Note: If you self-host the Cloudflare Worker in `cloudflare-worker/`, review its `console.log` statements and `observability.logs.persist` setting in `wrangler.jsonc` according to your own logging policy.)*

---

## Non-Commercial Compliance

All external services used in this stack permit free public non-commercial use:

- **Cloudflare Free Plan** (Email Routing, Workers, Tunnel)
- **Resend Free Tier** (100 emails/day, 3,000/month — capped at `MAX_EMAILS_GLOBAL_PER_DAY=90`)
- **OpenPhish Community Feed** & **URLhaus (`abuse.ch`, CC0)** synced locally every 6 hours
- **Google Safe Browsing Lookup API v4** (free non-commercial)
- **AbuseIPDB v2 Free Tier** (1,000 checks/day, cached 24h)
- **RDAP / DNS / TLS** open internet protocols (cached locally)
- **Google Gemini API** (`google-genai` SDK, Interactions API, `store=False`)

*VirusTotal Public API is intentionally omitted because its public terms restrict automated third-party redistribution.*

---

## Repository Layout

```text
.
├── app/
│   ├── analyzers/          # email_parser, url_analyzer, osint, scoring, screenshot_client, ai_analyst
│   ├── reporting/          # Jinja2 light-theme HTML/text templates, renderer, Resend mailer
│   ├── templates/          # landing.html (public web UI)
│   ├── config.py           # Pydantic settings loaded from .env
│   ├── main.py             # FastAPI app, webhook endpoint, /api/stats, landing page
│   ├── security.py         # HMAC verification, SSRF checks, defanging, loop & auth guards
│   ├── storage.py          # SQLite WAL quotas, cache, local threat feeds, anonymized audit_log
│   └── worker.py           # ARQ background worker, cron feed sync & cleanup
├── cloudflare-worker/      # Inbound Cloudflare Email Worker (worker.js + wrangler.jsonc)
├── renderer/               # Hardened read-only Playwright Chromium service
├── scripts/                # setup-ubuntu.sh, test_local.py
├── tests/                  # Unit tests covering parsing, scoring, security, reporting, URLs
├── docker-compose.yml      # 5-service stack with log rotation & health checks
├── Dockerfile              # API & worker container image
├── .env.example            # Template environment configuration (never commit .env)
└── LICENSE                 # PolyForm Noncommercial License 1.0.0
```

---

## Local Dry-Run CLI & Testing

Analyze any `.eml` file locally without making network requests or sending email:
```bash
docker compose exec api python scripts/test_local.py /path/to/sample.eml --no-network --no-ai --out-dir /tmp
```

Run the unit test suite (`24` tests across parsing, scoring, security, reporting, URL analysis, and Discord notifications):
```bash
docker compose exec api pytest -v
```

---

## License

Licensed for **non-commercial use only** under the [PolyForm Noncommercial License 1.0.0](LICENSE) (`PolyForm-Noncommercial-1.0.0`). Commercial use requires separate permission from the author.

Required Notice: Copyright 2026 Peter Stewart (https://checkyourspam.online)
