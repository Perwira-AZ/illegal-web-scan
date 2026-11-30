"""Application configuration loaded from environment / .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="RADAR_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Storage
    database_url: str = Field(default="sqlite:///./data/radar.db")
    evidence_dir: Path = Field(default=Path("./data/evidence"))

    # Web server
    web_host: str = Field(default="127.0.0.1")
    web_port: int = Field(default=8080)

    # Budget (DESIGN.md §13)
    total_cap_idr: int = Field(default=500_000)
    usd_idr_rate: int = Field(default=18_000)

    # Collector API keys
    brave_api_key: str = Field(default="")
    brave_free_monthly_requests: int = Field(default=1000)
    brave_cost_per_1k_usd: float = Field(default=5.0)
    urlscan_api_key: str = Field(default="")
    urlhaus_api_key: str = Field(default="")
    youtube_api_key: str = Field(default="")

    # LLM Classifier (DESIGN.md §6.5)
    first_pass_provider: str = Field(default="deepseek")  # deepseek | gemini
    first_pass_fallback_to_gemini: bool = Field(default=True)

    gemini_api_key: str = Field(default="")
    gemini_first_pass_model: str = Field(default="gemini-3.8-flash")
    gemini_first_pass_thinking: str = Field(default="low")
    gemini_second_look_model: str = Field(default="gemini-4-hydrogen")
    gemini_second_look_thinking: str = Field(default="medium")
    gemini_max_output_tokens: int = Field(default=4096)

    # DeepSeek V4.1 Flash via SandBase (OpenAI-compatible) — primary first pass
    deepseek_enabled: bool = Field(default=True)
    deepseek_api_key: str = Field(default="")
    deepseek_base_url: str = Field(default="https://api.sandbase.ai/v1")
    deepseek_model: str = Field(default="deepseek/deepseek-v4.1-flash:free")
    deepseek_thinking: str = Field(default="low")
    deepseek_max_retries: int = Field(default=2)

    # Free-tier opt-in search / infra collectors (disabled when key/token is blank; hard-capped to free quota)
    serpapi_api_key: str = Field(default="")
    serpapi_monthly_limit: int = Field(default=250)

    fofa_email: str = Field(default="")
    fofa_key: str = Field(default="")
    fofa_base_url: str = Field(default="https://fofa.info")
    fofa_monthly_limit: int = Field(default=300)

    censys_api_token: str = Field(default="")
    censys_org_id: str = Field(default="")
    censys_monthly_limit: int = Field(default=250)

    shodan_api_key: str = Field(default="")

    # Verifier & guardrails (DESIGN.md §2, §6.1, §6.3)
    verifier_concurrency: int = Field(default=2)
    verifier_page_timeout_ms: int = Field(default=20_000)
    verifier_hard_timeout_s: int = Field(default=45)
    host_min_interval_s: int = Field(default=10)
    host_max_daily_loads: int = Field(default=50)
    global_max_concurrent_loads: int = Field(default=3)
    enable_ocr: bool = Field(default=False)

    # DNS-over-HTTPS resolver
    doh_url: str = Field(default="https://cloudflare-dns.com/dns-query")

    # Default operator label
    default_reviewer: str = Field(default="operator")

    # Deployment secrets
    # Shared token the ctstream container sends to /api/internal/sighting (X-Radar-Token header)
    internal_token: str = Field(default="")
    # Password for the restricted radar_verifier DB role (`radar apply-roles`)
    verifier_db_password: str = Field(default="")

    def ensure_dirs(self) -> None:
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        (self.evidence_dir / "screenshots").mkdir(parents=True, exist_ok=True)
        (self.evidence_dir / "html").mkdir(parents=True, exist_ok=True)
        (self.evidence_dir / "manual").mkdir(parents=True, exist_ok=True)
        if self.database_url.startswith("sqlite:///"):
            db_path = Path(self.database_url.removeprefix("sqlite:///"))
            if str(db_path) != ":memory:":
                db_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
