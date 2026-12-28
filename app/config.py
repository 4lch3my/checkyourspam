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
    log_level: str = Field(default="INFO")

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
