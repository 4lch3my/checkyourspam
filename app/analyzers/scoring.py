from __future__ import annotations

from app.analyzers.url_analyzer import detect_display_name_brand_spoof
from app.models import (
    AIAnalysis,
    IOCSummary,
    OSINTResult,
    ParsedEmail,
    RiskSignal,
    URLAnalysis,
    Verdict,
)
from app.security import defang_domain, defang_url


def score_to_verdict(score: int) -> tuple[Verdict, str]:
    if score >= 60:
        return "HIGH_RISK", "High risk — likely phishing or scam"
    if score >= 26:
        return "SUSPICIOUS", "Caution — suspicious indicators detected"
    return "LIKELY_SAFE", "Low risk — no major threats detected"


def compute_risk_score(
    parsed: ParsedEmail,
    url_analyses: list[URLAnalysis],
    osint: OSINTResult,
) -> tuple[int, Verdict, str, list[RiskSignal], bool]:
    """Calculate deterministic risk score and structured signals from verified forensics."""
    signals: list[RiskSignal] = []
    has_confirmed_threat_intel = False

    # 1. Email header & sender authentication signals
    if parsed.analysis_mode == "eml_attachment":
        if parsed.auth.spf == "fail":
            signals.append(
                RiskSignal(
                    severity="medium",
                    category="email_auth",
                    score_delta=15,
                    plain_english="The sender's mail server failed a standard authenticity check (SPF).",
                    technical_detail="SPF=fail in Authentication-Results",
                )
            )
        if parsed.auth.dmarc == "fail":
            signals.append(
                RiskSignal(
                    severity="high",
                    category="email_auth",
                    score_delta=20,
                    plain_english="The email failed domain spoofing protection (DMARC).",
                    technical_detail="DMARC=fail in Authentication-Results",
                )
            )
        if parsed.auth.dkim == "fail":
            signals.append(
                RiskSignal(
                    severity="medium",
                    category="email_auth",
                    score_delta=10,
                    plain_english="The email's digital signature check failed (DKIM).",
                    technical_detail="DKIM=fail in Authentication-Results",
                )
            )
        if parsed.reply_to_domain and parsed.from_domain and parsed.reply_to_domain != parsed.from_domain:
            signals.append(
                RiskSignal(
                    severity="medium",
                    category="header_mismatch",
                    score_delta=15,
                    plain_english="Replies are redirected to a different web domain than the sender shown.",
                    technical_detail=f"From domain {defang_domain(parsed.from_domain)} != Reply-To {defang_domain(parsed.reply_to_domain)}",
                )
            )

    spoofed_brand = detect_display_name_brand_spoof(parsed.from_display, parsed.from_domain)
    if spoofed_brand:
        signals.append(
            RiskSignal(
                severity="high",
                category="brand_spoof",
                score_delta=25,
                plain_english=f"The sender name claims to be {spoofed_brand.title()}, but the email address belongs to an unrelated domain.",
                technical_detail=f"Display name '{parsed.from_display}' sent from {defang_domain(parsed.from_domain)}",
            )
        )

    # 2. AbuseIPDB reputation
    for ip, info in osint.abuseipdb_scores.items():
        if info.abuse_confidence_score >= 80:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="ip_reputation",
                    score_delta=30,
                    plain_english="A server connected to this email has been widely reported for online abuse or attacks.",
                    technical_detail=f"IP {ip} AbuseIPDB={info.abuse_confidence_score}% ({info.total_reports} reports, {info.country_code})",
                )
            )
        elif info.abuse_confidence_score >= 50:
            signals.append(
                RiskSignal(
                    severity="medium",
                    category="ip_reputation",
                    score_delta=20,
                    plain_english="A server connected to this email has a poor abuse reputation.",
                    technical_detail=f"IP {ip} AbuseIPDB={info.abuse_confidence_score}% ({info.total_reports} reports, {info.country_code})",
                )
            )

    # 3. URL & domain analysis signals
    for ua in url_analyses:
        di = ua.domain_intel
        if ua.safe_browsing_threats:
            has_confirmed_threat_intel = True
            signals.append(
                RiskSignal(
                    severity="critical",
                    category="threat_intel",
                    score_delta=85,
                    plain_english="Google Safe Browsing flagged this link as dangerous.",
                    technical_detail=f"Google Safe Browsing ({', '.join(ua.safe_browsing_threats)}): {ua.defanged_final}",
                )
            )
        if ua.openphish_match:
            has_confirmed_threat_intel = True
            signals.append(
                RiskSignal(
                    severity="critical",
                    category="threat_intel",
                    score_delta=85,
                    plain_english="This link matches an active phishing website listed on OpenPhish.",
                    technical_detail=f"OpenPhish match: {ua.defanged_final}",
                )
            )
        if ua.urlhaus_match:
            has_confirmed_threat_intel = True
            signals.append(
                RiskSignal(
                    severity="critical",
                    category="threat_intel",
                    score_delta=85,
                    plain_english="This link is listed as an active malware distribution site on URLhaus.",
                    technical_detail=f"URLhaus match: {ua.defanged_final}",
                )
            )
        if ua.has_credentials_in_url:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="url_trick",
                    score_delta=30,
                    plain_english="A link uses a deceptive '@' web address trick to disguise the real destination.",
                    technical_detail=f"Credentials/authority trick in URL: {ua.defanged_original}",
                )
            )
        if ua.is_ip_literal:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="url_trick",
                    score_delta=25,
                    plain_english="A link points directly to a raw numeric server address instead of a real company name.",
                    technical_detail=f"IP-literal URL: {ua.defanged_final}",
                )
            )
        if ua.anchor_mismatch:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="url_trick",
                    score_delta=20,
                    plain_english="A link's visible text shows one website, but clicking it takes you somewhere completely different.",
                    technical_detail=f"Anchor '{ua.anchor_text[:80]}' -> {ua.defanged_final}",
                )
            )
        if ua.source == "qr_code":
            signals.append(
                RiskSignal(
                    severity="low",
                    category="qr_code",
                    score_delta=10,
                    plain_english="This email hides a link inside a QR code image (a common trick to bypass spam filters).",
                    technical_detail=f"QR code decoded URL: {ua.defanged_original}",
                )
            )

        if di:
            if di.lookalike_brand:
                signals.append(
                    RiskSignal(
                        severity="high",
                        category="lookalike_domain",
                        score_delta=35,
                        plain_english=f"A link pretends to be {di.lookalike_brand.title()}, using a lookalike web address.",
                        technical_detail=f"Lookalike for {di.lookalike_brand}: {defang_domain(di.domain)}",
                    )
                )
            if di.is_punycode:
                signals.append(
                    RiskSignal(
                        severity="high",
                        category="punycode",
                        score_delta=25,
                        plain_english="A link uses disguised international characters (Punycode) that can mimic real brands.",
                        technical_detail=f"IDN/Punycode host: {defang_domain(di.domain)}",
                    )
                )
            if di.age_days is not None:
                if di.age_days < 7:
                    signals.append(
                        RiskSignal(
                            severity="high",
                            category="domain_age",
                            score_delta=35,
                            plain_english=f"A linked website is brand new (registered only {di.age_days} day(s) ago) — a major scam sign.",
                            technical_detail=f"{defang_domain(di.registered_domain)} created {di.created_at} ({di.age_days} days old)",
                        )
                    )
                elif di.age_days < 30:
                    signals.append(
                        RiskSignal(
                            severity="medium",
                            category="domain_age",
                            score_delta=25,
                            plain_english=f"A linked website was created very recently ({di.age_days} days ago).",
                            technical_detail=f"{defang_domain(di.registered_domain)} created {di.created_at} ({di.age_days} days old)",
                        )
                    )
                elif di.age_days < 90:
                    signals.append(
                        RiskSignal(
                            severity="low",
                            category="domain_age",
                            score_delta=10,
                            plain_english=f"A linked website is less than 3 months old ({di.age_days} days).",
                            technical_detail=f"{defang_domain(di.registered_domain)} created {di.created_at} ({di.age_days} days old)",
                        )
                    )

        # Password form combined with untrusted/young/lookalike/mismatch context
        if ua.screenshot and ua.screenshot.has_password_form:
            untrusted_context = bool(
                di
                and (
                    di.lookalike_brand
                    or di.is_punycode
                    or (di.age_days is not None and di.age_days < 90)
                )
            ) or ua.anchor_mismatch or ua.is_ip_literal or ua.has_credentials_in_url
            if untrusted_context:
                signals.append(
                    RiskSignal(
                        severity="high",
                        category="credential_form",
                        score_delta=30,
                        plain_english="The linked page displays a password login form on a suspicious or newly created website.",
                        technical_detail=f"Password input detected on {ua.defanged_final}",
                    )
                )

        # Form exfiltration & cross-domain submission detected by Playwright
        if ua.screenshot and ua.screenshot.exfil_endpoint_detected:
            signals.append(
                RiskSignal(
                    severity="critical",
                    category="form_exfiltration",
                    score_delta=45,
                    plain_english="The linked page sends submitted information to a known third-party webhook or messaging service commonly abused by scammers.",
                    technical_detail=f"Exfiltration endpoint detected on {ua.defanged_final}",
                )
            )
        elif ua.screenshot and ua.screenshot.cross_domain_form_action:
            delta = 35 if ua.screenshot.has_password_form else 15
            sev = "high" if ua.screenshot.has_password_form else "medium"
            domains_str = ", ".join(defang_domain(d) for d in ua.screenshot.form_action_domains[:3])
            signals.append(
                RiskSignal(
                    severity=sev,  # type: ignore[arg-type]
                    category="cross_domain_form",
                    score_delta=delta,
                    plain_english="A form on the linked page submits data to a different website than the one shown in the address bar.",
                    technical_detail=f"Cross-domain form action -> {domains_str or 'external'}",
                )
            )

    # 3b. Linkless scam & Unicode obfuscation signals
    if parsed.unicode_anomalies:
        has_strong_obfuscation = any(
            "bidi" in a.lower() or "mixed-script" in a.lower() for a in parsed.unicode_anomalies
        )
        signals.append(
            RiskSignal(
                severity="high" if has_strong_obfuscation else "low",
                category="unicode_obfuscation",
                score_delta=20 if has_strong_obfuscation else 10,
                plain_english="The message contains hidden or disguised characters sometimes used to slip past spam filters or mimic familiar words.",
                technical_detail="; ".join(parsed.unicode_anomalies),
            )
        )

    if parsed.crypto_addresses:
        signals.append(
            RiskSignal(
                severity="medium",
                category="crypto_wallet",
                score_delta=20,
                plain_english="The message includes a cryptocurrency wallet address, which is commonly used in extortion and payment scams.",
                technical_detail=f"Crypto address(es) detected: {', '.join(parsed.crypto_addresses[:3])}",
            )
        )

    if parsed.free_webmail_impersonation:
        signals.append(
            RiskSignal(
                severity="high",
                category="free_webmail_impersonation",
                score_delta=20,
                plain_english=f"The email uses a free personal account ({defang_domain(parsed.from_domain)}) while referencing official billing, support, or brand terms.",
                technical_detail=f"Free webmail ({defang_domain(parsed.from_domain)}) matched keyword '{parsed.free_webmail_impersonation}'",
            )
        )

    if parsed.phone_numbers:
        urgent_or_billing = bool(parsed.free_webmail_impersonation) or any(
            kw in (parsed.subject + " " + parsed.body_text).lower()
            for kw in ("invoice", "charged", "refund", "cancel", "subscription", "call immediately", "fraud", "support")
        )
        signals.append(
            RiskSignal(
                severity="medium" if urgent_or_billing else "info",
                category="callback_phone",
                score_delta=15 if urgent_or_billing else 5,
                plain_english=(
                    "The message urges you to call a phone number about billing or support — a common callback scam tactic."
                    if urgent_or_billing
                    else "A phone number was found in the email body; verify it independently before calling."
                ),
                technical_detail=f"Phone number(s): {', '.join(parsed.phone_numbers[:3])}",
            )
        )

    # 4. Static attachment triage signals
    for att in parsed.attachments:
        if att.is_dangerous_ext:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="attachment",
                    score_delta=35,
                    plain_english=f"The attachment '{att.filename}' is a risky file type that can run code or trick you into entering passwords.",
                    technical_detail=f"Dangerous extension on {att.filename} (detected={att.detected_type}, sha256={att.sha256[:16]}...)",
                )
            )
        if att.extension_mismatch:
            signals.append(
                RiskSignal(
                    severity="critical",
                    category="attachment",
                    score_delta=50,
                    plain_english=f"The attachment '{att.filename}' is disguised — its real file format does not match its name.",
                    technical_detail=f"Magic mismatch: filename={att.filename}, detected={att.detected_type}",
                )
            )
        if att.has_macros:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="attachment",
                    score_delta=40,
                    plain_english=f"The Office document '{att.filename}' contains executable macros, commonly used by malware.",
                    technical_detail=f"VBA macros detected in {att.filename}",
                )
            )
        if att.is_encrypted_archive:
            signals.append(
                RiskSignal(
                    severity="medium",
                    category="attachment",
                    score_delta=20,
                    plain_english=f"The attachment '{att.filename}' is a password-protected archive, often used to hide malware from scanners.",
                    technical_detail=f"Encrypted ZIP flags set on {att.filename}",
                )
            )

    raw_score = sum(s.score_delta for s in signals)
    score = max(0, min(100, raw_score))
    if has_confirmed_threat_intel:
        score = max(80, score)

    verdict, label = score_to_verdict(score)
    return score, verdict, label, signals, has_confirmed_threat_intel


def compute_link_risk_score(
    ua: URLAnalysis,
    osint: OSINTResult,
) -> tuple[int, Verdict, str, list[RiskSignal], bool]:
    """Calculate deterministic risk score and structured signals for a standalone link."""
    signals: list[RiskSignal] = []
    has_confirmed_threat_intel = False
    di = ua.domain_intel

    # 1. Confirmed threat intelligence hits
    if ua.safe_browsing_threats:
        has_confirmed_threat_intel = True
        signals.append(
            RiskSignal(
                severity="critical",
                category="threat_intel",
                score_delta=85,
                plain_english="Google Safe Browsing flagged this link as dangerous.",
                technical_detail=f"Google Safe Browsing ({', '.join(ua.safe_browsing_threats)}): {ua.defanged_final}",
            )
        )
    if ua.openphish_match:
        has_confirmed_threat_intel = True
        signals.append(
            RiskSignal(
                severity="critical",
                category="threat_intel",
                score_delta=85,
                plain_english="This link matches an active phishing website listed on OpenPhish.",
                technical_detail=f"OpenPhish match: {ua.defanged_final}",
            )
        )
    if ua.urlhaus_match:
        has_confirmed_threat_intel = True
        signals.append(
            RiskSignal(
                severity="critical",
                category="threat_intel",
                score_delta=85,
                plain_english="This link is listed as an active malware distribution site on URLhaus.",
                technical_detail=f"URLhaus match: {ua.defanged_final}",
            )
        )

    # 2. URL tricks & obfuscation
    if ua.has_credentials_in_url:
        signals.append(
            RiskSignal(
                severity="high",
                category="url_trick",
                score_delta=30,
                plain_english="The link uses a deceptive '@' web address trick to disguise the real destination.",
                technical_detail=f"Credentials/authority trick in URL: {ua.defanged_original}",
            )
        )
    if ua.is_ip_literal:
        signals.append(
            RiskSignal(
                severity="high",
                category="url_trick",
                score_delta=25,
                plain_english="The link points directly to a raw numeric server address instead of a real company domain.",
                technical_detail=f"IP-literal URL: {ua.defanged_final}",
            )
        )

    # 3. Domain intelligence
    if di:
        if di.lookalike_brand:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="lookalike_domain",
                    score_delta=35,
                    plain_english=f"This website pretends to be {di.lookalike_brand.title()}, using a lookalike web address.",
                    technical_detail=f"Lookalike for {di.lookalike_brand}: {defang_domain(di.domain)}",
                )
            )
        if di.is_punycode:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="punycode",
                    score_delta=25,
                    plain_english="This web address uses disguised international characters (Punycode) that can mimic real brands.",
                    technical_detail=f"IDN/Punycode host: {defang_domain(di.domain)}",
                )
            )
        if di.age_days is not None:
            if di.age_days < 7:
                signals.append(
                    RiskSignal(
                        severity="high",
                        category="domain_age",
                        score_delta=35,
                        plain_english=f"This website is brand new (registered only {di.age_days} day(s) ago) — a major scam sign.",
                        technical_detail=f"{defang_domain(di.registered_domain)} created {di.created_at} ({di.age_days} days old)",
                    )
                )
            elif di.age_days < 30:
                signals.append(
                    RiskSignal(
                        severity="medium",
                        category="domain_age",
                        score_delta=25,
                        plain_english=f"This website was created very recently ({di.age_days} days ago).",
                        technical_detail=f"{defang_domain(di.registered_domain)} created {di.created_at} ({di.age_days} days old)",
                    )
                )
            elif di.age_days < 90:
                signals.append(
                    RiskSignal(
                        severity="low",
                        category="domain_age",
                        score_delta=10,
                        plain_english=f"This website is less than 3 months old ({di.age_days} days).",
                        technical_detail=f"{defang_domain(di.registered_domain)} created {di.created_at} ({di.age_days} days old)",
                    )
                )

    # 4. Transport / TLS signals
    final_lower = (ua.final_url or "").lower()
    is_plain_http = final_lower.startswith("http://")
    if is_plain_http and not ua.error:
        signals.append(
            RiskSignal(
                severity="low",
                category="transport",
                score_delta=10,
                plain_english="This website does not use HTTPS encryption.",
                technical_detail=f"Unencrypted HTTP final destination: {ua.defanged_final}",
            )
        )
    if final_lower.startswith("https://") and di and di.tls_error:
        signals.append(
            RiskSignal(
                severity="medium",
                category="tls_error",
                score_delta=20,
                plain_english="The website's SSL/TLS security certificate failed validation.",
                technical_detail=f"TLS error on {defang_domain(di.domain)}: {di.tls_error}",
            )
        )

    # 5. Excessive redirect hops
    if len(ua.redirect_chain) >= 4:
        signals.append(
            RiskSignal(
                severity="low",
                category="redirects",
                score_delta=10,
                plain_english="The link passes through multiple redirects before reaching its final destination.",
                technical_detail=f"{len(ua.redirect_chain)} hops to {ua.defanged_final}",
            )
        )

    # 6. Hosting IP reputation (AbuseIPDB)
    for ip, info in osint.abuseipdb_scores.items():
        if info.abuse_confidence_score >= 80:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="ip_reputation",
                    score_delta=30,
                    plain_english="The server hosting this website has been widely reported for online abuse or attacks.",
                    technical_detail=f"IP {ip} AbuseIPDB={info.abuse_confidence_score}% ({info.total_reports} reports, {info.country_code})",
                )
            )
        elif info.abuse_confidence_score >= 50:
            signals.append(
                RiskSignal(
                    severity="medium",
                    category="ip_reputation",
                    score_delta=20,
                    plain_english="The server hosting this website has a poor abuse reputation.",
                    technical_detail=f"IP {ip} AbuseIPDB={info.abuse_confidence_score}% ({info.total_reports} reports, {info.country_code})",
                )
            )

    # 7. Playwright screenshot & form inspection
    if ua.screenshot and ua.screenshot.has_password_form:
        untrusted_context = bool(
            di
            and (
                di.lookalike_brand
                or di.is_punycode
                or (di.age_days is not None and di.age_days < 90)
            )
        ) or ua.is_ip_literal or ua.has_credentials_in_url or is_plain_http
        if untrusted_context:
            signals.append(
                RiskSignal(
                    severity="high",
                    category="credential_form",
                    score_delta=30,
                    plain_english="This page displays a password login form on a suspicious, unencrypted, or newly created website.",
                    technical_detail=f"Password input detected on {ua.defanged_final}",
                )
            )

    if ua.screenshot and ua.screenshot.exfil_endpoint_detected:
        signals.append(
            RiskSignal(
                severity="critical",
                category="form_exfiltration",
                score_delta=45,
                plain_english="This page sends submitted information to a known third-party webhook or messaging service commonly abused by scammers.",
                technical_detail=f"Exfiltration endpoint detected on {ua.defanged_final}",
            )
        )
    elif ua.screenshot and ua.screenshot.cross_domain_form_action:
        delta = 35 if ua.screenshot.has_password_form else 15
        sev = "high" if ua.screenshot.has_password_form else "medium"
        domains_str = ", ".join(defang_domain(d) for d in ua.screenshot.form_action_domains[:3])
        signals.append(
            RiskSignal(
                severity=sev,  # type: ignore[arg-type]
                category="cross_domain_form",
                score_delta=delta,
                plain_english="A form on this page submits data to a different website than the one shown in the address bar.",
                technical_detail=f"Cross-domain form action -> {domains_str or 'external'}",
            )
        )

    raw_score = sum(s.score_delta for s in signals)
    score = max(0, min(100, raw_score))
    if has_confirmed_threat_intel:
        score = max(80, score)

    verdict, label = score_to_verdict(score)
    return score, verdict, label, signals, has_confirmed_threat_intel


def merge_ai_score(
    base_score: int,
    signals: list[RiskSignal],
    ai_analysis: AIAnalysis,
    has_confirmed_threat_intel: bool,
    subject_noun: str = "emails",
) -> tuple[int, Verdict, str, list[RiskSignal]]:
    """Blend AI social-engineering assessment without ever lowering confirmed threat hits."""
    merged_signals = list(signals)
    final_score = base_score

    if not ai_analysis.used_fallback:
        ai_score = ai_analysis.social_engineering_score
        if ai_score >= 70 and base_score < 70:
            delta = min(40, int((ai_score - base_score) * 0.65))
            if delta > 0:
                final_score = min(100, base_score + delta)
                merged_signals.append(
                    RiskSignal(
                        severity="high" if ai_score >= 80 else "medium",
                        category="ai_social_engineering",
                        score_delta=delta,
                        plain_english=f"AI analysis detected strong scam or manipulation tactics ({ai_analysis.scam_category.replace('_', ' ')}).",
                        technical_detail=f"Gemini social_engineering_score={ai_score}/100 category={ai_analysis.scam_category}",
                    )
                )
        elif ai_score >= 45 and base_score < 45:
            delta = min(20, int((ai_score - base_score) * 0.5))
            if delta > 0:
                final_score = min(100, base_score + delta)
                merged_signals.append(
                    RiskSignal(
                        severity="medium",
                        category="ai_social_engineering",
                        score_delta=delta,
                        plain_english=f"AI analysis noticed patterns commonly used in suspicious or deceptive {subject_noun}.",
                        technical_detail=f"Gemini social_engineering_score={ai_score}/100 category={ai_analysis.scam_category}",
                    )
                )

    if has_confirmed_threat_intel:
        final_score = max(80, final_score)

    final_score = max(0, min(100, final_score))
    verdict, label = score_to_verdict(final_score)
    return final_score, verdict, label, merged_signals


def build_iocs(
    parsed: ParsedEmail,
    url_analyses: list[URLAnalysis],
    osint: OSINTResult,
) -> IOCSummary:
    domains: set[str] = set()
    urls: set[str] = set()
    ips: set[str] = set()
    hashes: set[str] = set()

    if parsed.originating_ip:
        ips.add(parsed.originating_ip)
    ips.update(osint.abuseipdb_scores.keys())

    for ua in url_analyses:
        urls.add(defang_url(ua.original_url))
        urls.add(defang_url(ua.final_url))
        if ua.domain_intel:
            if ua.domain_intel.domain:
                domains.add(defang_domain(ua.domain_intel.domain))
            if ua.domain_intel.registered_domain:
                domains.add(defang_domain(ua.domain_intel.registered_domain))
            ips.update(ua.domain_intel.resolved_ips)

    for att in parsed.attachments:
        if att.sha256:
            hashes.add(f"{att.sha256} ({att.filename})")

    return IOCSummary(
        defanged_domains=sorted(domains),
        defanged_urls=sorted(urls),
        ips=sorted(ips),
        sha256_hashes=sorted(hashes),
    )


def build_link_iocs(
    ua: URLAnalysis,
    osint: OSINTResult,
) -> IOCSummary:
    domains: set[str] = set()
    urls: set[str] = set()
    ips: set[str] = set(osint.abuseipdb_scores.keys())

    if ua.original_url:
        urls.add(defang_url(ua.original_url))
    if ua.final_url:
        urls.add(defang_url(ua.final_url))
    for hop in ua.redirect_chain:
        urls.add(defang_url(hop))

    if ua.domain_intel:
        if ua.domain_intel.domain:
            domains.add(defang_domain(ua.domain_intel.domain))
        if ua.domain_intel.registered_domain:
            domains.add(defang_domain(ua.domain_intel.registered_domain))
        ips.update(ua.domain_intel.resolved_ips)

    return IOCSummary(
        defanged_domains=sorted(domains),
        defanged_urls=sorted(urls),
        ips=sorted(ips),
        sha256_hashes=[],
    )
