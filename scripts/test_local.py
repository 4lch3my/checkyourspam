#!/usr/bin/env python3
"""Run the CheckYourSpam analyzer pipeline locally on an .eml file.

Examples:
  python scripts/test_local.py sample.eml --no-network
  python scripts/test_local.py sample.eml
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings
from app.reporting.renderer import render_report_emails
from app.storage import Storage
from app.worker import run_analysis_pipeline


async def _main() -> None:
    parser = argparse.ArgumentParser(description="Analyze a local .eml file and write preview.html + report.json")
    parser.add_argument("eml_path", type=Path, help="Path to an .eml file")
    parser.add_argument("--from", dest="envelope_from", default="tester@example.com", help="Simulated envelope sender")
    parser.add_argument("--no-network", action="store_true", help="Disable outbound HTTP/DNS/RDAP/OSINT calls")
    parser.add_argument("--no-screenshots", action="store_true", help="Skip Playwright renderer calls")
    parser.add_argument("--no-ai", action="store_true", help="Use deterministic fallback instead of Gemini")
    parser.add_argument("--out-dir", type=Path, default=Path("."), help="Directory for preview.html and report.json")
    args = parser.parse_args()

    raw_bytes = args.eml_path.read_bytes()
    settings = get_settings()

    storage: Storage | None = None
    if not args.no_network:
        storage = Storage(Path("/tmp/checkyourspam_local_test.db"))
        await storage.init()

    try:
        report = await run_analysis_pipeline(
            job_id="local-test",
            raw_bytes=raw_bytes,
            envelope_from=args.envelope_from,
            storage=storage,
            enable_network=not args.no_network,
            enable_screenshots=not (args.no_network or args.no_screenshots),
            enable_ai=not args.no_ai,
        )
    finally:
        if storage is not None:
            await storage.close()

    subject, html_body, text_body, json_bytes, _ = render_report_emails(report)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    html_path = args.out_dir / "preview.html"
    json_path = args.out_dir / "report.json"
    html_path.write_text(html_body, encoding="utf-8")
    json_path.write_bytes(json_bytes)

    print(f"Subject: {subject}")
    print(f"Verdict: {report.verdict} ({report.risk_score}/100)")
    print(f"Mode:    {report.email.analysis_mode}")
    print(f"Wrote:   {html_path} and {json_path}")
    print("\n--- Plain-Text Preview ---\n")
    print(text_body[:2000])


if __name__ == "__main__":
    asyncio.run(_main())
