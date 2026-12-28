from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


AnalysisMode = Literal["eml_attachment", "inline_forward", "direct"]
LinkSource = Literal["html_href", "html_form", "plain_text", "qr_code", "pdf"]
Severity = Literal["critical", "high", "medium", "low", "info"]
Verdict = Literal["LIKELY_SAFE", "SUSPICIOUS", "HIGH_RISK"]


class AuthResult(BaseModel):
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    arc: str = "none"
    raw_header: str = ""


class AttachmentInfo(BaseModel):
    filename: str
    content_type: str = "application/octet-stream"
    size_bytes: int = 0
    sha256: str = ""
    detected_type: str = "unknown"
    extension_mismatch: bool = False
    is_dangerous_ext: bool = False
    has_macros: bool = False
    is_encrypted_archive: bool = False
    extracted_urls: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ExtractedLink(BaseModel):
    url: str
    source: LinkSource
    anchor_text: str = ""
    anchor_mismatch: bool = False


class ParsedEmail(BaseModel):
    analysis_mode: AnalysisMode = "direct"
    submitter_email: str = ""
    subject: str = ""
    from_raw: str = ""
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_address: str = ""
    reply_to_domain: str = ""
    return_path_address: str = ""
    return_path_domain: str = ""
    message_id: str = ""
    date_header: str = ""
    originating_ip: str | None = None
    received_hops: list[str] = Field(default_factory=list)
    auth: AuthResult = Field(default_factory=AuthResult)
    body_text: str = ""
    links: list[ExtractedLink] = Field(default_factory=list)
    qr_urls: list[str] = Field(default_factory=list)
    attachments: list[AttachmentInfo] = Field(default_factory=list)
    header_warnings: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    crypto_addresses: list[str] = Field(default_factory=list)
    unicode_anomalies: list[str] = Field(default_factory=list)
    free_webmail_impersonation: str | None = None


class DomainIntel(BaseModel):
    domain: str
    registered_domain: str = ""
    is_punycode: bool = False
    lookalike_brand: str | None = None
    created_at: str | None = None
    age_days: int | None = None
    registrar: str | None = None
    has_mx: bool = False
    has_spf: bool = False
    has_dmarc: bool = False
    resolved_ips: list[str] = Field(default_factory=list)
    tls_issuer: str | None = None
    tls_not_before: str | None = None
    tls_age_days: int | None = None
    tls_error: str | None = None


class AbuseIPScore(BaseModel):
    ip: str
    abuse_confidence_score: int = 0
    total_reports: int = 0
    country_code: str = ""
    isp: str = ""
    domain: str = ""


class OSINTResult(BaseModel):
    safe_browsing_matches: dict[str, list[str]] = Field(default_factory=dict)
    openphish_match: list[str] = Field(default_factory=list)
    urlhaus_match: list[str] = Field(default_factory=list)
    abuseipdb_scores: dict[str, AbuseIPScore] = Field(default_factory=dict)


class ScreenshotResult(BaseModel):
    url: str
    final_url: str = ""
    page_title: str = ""
    has_password_form: bool = False
    has_login_keywords: bool = False
    form_action_domains: list[str] = Field(default_factory=list)
    cross_domain_form_action: bool = False
    exfil_endpoint_detected: bool = False
    image_b64: str | None = None
    mime_type: str = "image/jpeg"
    error: str | None = None


class URLAnalysis(BaseModel):
    original_url: str
    defanged_original: str
    final_url: str
    defanged_final: str
    redirect_chain: list[str] = Field(default_factory=list)
    defanged_chain: list[str] = Field(default_factory=list)
    status_code: int | None = None
    source: LinkSource = "plain_text"
    anchor_text: str = ""
    anchor_mismatch: bool = False
    has_credentials_in_url: bool = False
    is_ip_literal: bool = False
    domain_intel: DomainIntel | None = None
    safe_browsing_threats: list[str] = Field(default_factory=list)
    openphish_match: bool = False
    urlhaus_match: bool = False
    screenshot: ScreenshotResult | None = None
    error: str | None = None


class RiskSignal(BaseModel):
    severity: Severity
    category: str
    score_delta: int
    plain_english: str
    technical_detail: str


class AIAnalysis(BaseModel):
    scam_category: str = Field(
        default="unknown",
        description="Short category label, e.g. 'phishing', 'credential_harvest', 'invoice_fraud', 'malware_delivery', 'tech_support_scam', 'legitimate', 'unknown'.",
    )
    social_engineering_score: int = Field(
        default=0,
        ge=0,
        le=100,
        description="0-100 assessment of social engineering, impersonation, urgency, and scam likelihood.",
    )
    bottom_line: str = Field(
        default="",
        description="One or two calm, plain-English sentences for a non-technical reader explaining the risk.",
    )
    recommended_actions: list[str] = Field(
        default_factory=list,
        description="3 to 5 concrete, plain-English steps the user should take right now.",
    )
    plain_english_reasons: list[str] = Field(
        default_factory=list,
        description="Concise bullet points in everyday language explaining why this email was flagged or looks safe.",
    )
    visual_findings: list[str] = Field(
        default_factory=list,
        description="Observations from the website screenshot(s), e.g. fake Microsoft login form or mismatched logo. Empty if no screenshots.",
    )
    used_fallback: bool = Field(
        default=False,
        description="True if deterministic fallback generated this summary instead of Gemini.",
    )


class IOCSummary(BaseModel):
    defanged_domains: list[str] = Field(default_factory=list)
    defanged_urls: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    sha256_hashes: list[str] = Field(default_factory=list)


class AnalysisReport(BaseModel):
    job_id: str
    analyzed_at: str
    verdict: Verdict
    verdict_label: str
    risk_score: int = Field(ge=0, le=100)
    email: ParsedEmail
    url_analyses: list[URLAnalysis] = Field(default_factory=list)
    osint: OSINTResult = Field(default_factory=OSINTResult)
    signals: list[RiskSignal] = Field(default_factory=list)
    ai: AIAnalysis = Field(default_factory=AIAnalysis)
    iocs: IOCSummary = Field(default_factory=IOCSummary)
    processing_ms: int = 0


class LinkCheckRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    turnstile_token: str = Field(default="", max_length=4096)


class LinkCheckReport(BaseModel):
    job_id: str
    analyzed_at: str
    verdict: Verdict
    verdict_label: str
    risk_score: int = Field(ge=0, le=100)
    url_analysis: URLAnalysis
    osint: OSINTResult = Field(default_factory=OSINTResult)
    signals: list[RiskSignal] = Field(default_factory=list)
    ai: AIAnalysis = Field(default_factory=AIAnalysis)
    iocs: IOCSummary = Field(default_factory=IOCSummary)
    virustotal_url: str = ""
    cached: bool = False
    processing_ms: int = 0
