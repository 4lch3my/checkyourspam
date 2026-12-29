from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Inbound webhook & domain
    webhook_secret: str = Field(default="")
    webhook_max_age_seconds: int = Field(default=300)
    check_address: str = Field(default="check@checkyourspam.online")

    # Outbound email (Resend)
    resend_api_key: str = Field(default="")
    reply_from_address: str = Field(
        default="CheckYourSpam <reports@reply.checkyourspam.online>"
    )

    # Isolated Playwright renderer
    renderer_url: str = Field(default="http://renderer:8001")
    renderer_token: str = Field(default="")
    renderer_timeout_seconds: int = Field(default=25)

    # Non-commercial OSINT APIs
    google_safe_browsing_key: str = Field(default="")
    abuseipdb_api_key: str = Field(default="")
    urlhaus_auth_key: str = Field(default="")

    # Gemini AI (google-genai SDK, Interactions API)
    gemini_api_key: str = Field(default="")
    gemini_model: str = Field(default="gemini-3.8-flash")
    gemini_fallback_models: str = Field(default="gemini-3.5-flash-lite,gemini-3.1-flash-lite")
    gemini_per_model_timeout_seconds: int = Field(default=15)
    gemini_timeout_seconds: int = Field(default=30)

    @property
    def gemini_model_candidates(self) -> list[str]:
        candidates = [
            self.gemini_model.strip(),
            *[m.strip() for m in self.gemini_fallback_models.split(",") if m.strip()],
        ]
        seen: set[str] = set()
        deduped: list[str] = []
        for m in candidates:
            if m and m not in seen:
                seen.add(m)
                deduped.append(m)
        return deduped

    # Public abuse & quota guardrails
    require_authenticated_submitter: bool = Field(default=True)
    max_emails_per_sender_per_day: int = Field(default=5)
    max_emails_global_per_day: int = Field(default=90)
    max_email_size_mb: int = Field(default=10)
    max_links_per_email: int = Field(default=5)
    max_screenshots_per_email: int = Field(default=2)
    retention_hours: int = Field(default=24)

    # Timeouts & limits
    http_timeout_seconds: float = Field(default=8.0)
    max_redirect_hops: int = Field(default=8)
    rdap_cache_ttl_seconds: int = Field(default=86400)
    abuseipdb_cache_ttl_seconds: int = Field(default=86400)
    threat_intel_cache_ttl_seconds: int = Field(default=21600)

    # Paths & queue
    data_dir: Path = Field(default=Path("/data"))
    redis_url: str = Field(default="redis://redis:6379/0")
    api_internal_url: str = Field(default="http://api:8000")
    log_level: str = Field(default="INFO")

    # Optional Discord monitoring webhooks (zero PII)
    discord_webhook_url: str = Field(default="")
    discord_health_webhook_url: str = Field(default="")
    discord_notify_on_email: bool = Field(default=True)
    discord_quota_warn_percent: int = Field(default=80)
    discord_summary_hour_utc: int = Field(default=8)

    # Public Web Link Checker (CheckYourLink)
    link_check_enabled: bool = Field(default=True)
    link_check_allowed_origins: str = Field(
        default="https://checkyourspam.online"
    )
    link_check_max_per_ip_per_day: int = Field(default=15)
    link_check_max_global_per_day: int = Field(default=250)
    link_check_result_ttl_seconds: int = Field(default=600)
    link_check_cache_ttl_seconds: int = Field(default=1800)
    turnstile_site_key: str = Field(default="")
    turnstile_secret_key: str = Field(default="")

    # Optional Kasm Workspaces isolated browser sandbox (CheckYourLink)
    kasm_host: str = Field(default="")
    kasm_api_key: str = Field(default="")
    kasm_api_key_secret: str = Field(default="")
    kasm_firefox_image_id: str = Field(default="")
    kasm_slot_user_ids: str = Field(default="")
    kasm_max_sessions_per_ip_per_day: int = Field(default=5)
    kasm_max_sessions_global_per_day: int = Field(default=60)
    kasm_request_timeout_seconds: float = Field(default=20.0)

    @property
    def kasm_slot_user_id_list(self) -> list[str]:
        return [u.strip() for u in self.kasm_slot_user_ids.split(",") if u.strip()]

    @property
    def kasm_enabled(self) -> bool:
        return bool(
            self.kasm_host.strip()
            and self.kasm_api_key.strip()
            and self.kasm_api_key_secret.strip()
            and self.kasm_firefox_image_id.strip()
            and self.kasm_slot_user_id_list
        )

    @property
    def link_check_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.link_check_allowed_origins.split(",") if o.strip()]

    @property
    def max_email_size_bytes(self) -> int:
        return self.max_email_size_mb * 1024 * 1024

    @property
    def spool_dir(self) -> Path:
        return self.data_dir / "spool"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "analyzer.db"

    @property
    def tldextract_cache_dir(self) -> Path:
        return self.data_dir / "tldextract"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
