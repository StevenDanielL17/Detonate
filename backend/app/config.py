"""Application settings loaded from environment variables and .env."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for the Detonate backend and spike runner."""

    e2b_api_key: str = Field(default="", alias="E2B_API_KEY")
    honeypot_public_url: str = Field(default="", alias="DETONATE_HONEYPOT_PUBLIC_URL")
    e2b_template: str = Field(default="auto", alias="DETONATE_E2B_TEMPLATE")
    db_path: Path = Field(default=Path("backend/detonate.db"), alias="DETONATE_DB_PATH")
    timeout_seconds: int = Field(default=90, alias="DETONATE_TIMEOUT_SECONDS")
    llm_api_key: str = Field(default="", alias="LLM_API_KEY")
    llm_base_url: str = Field(default="https://openrouter.ai/api/v1", alias="LLM_BASE_URL")
    llm_model: str = Field(default="google/gemini-2.5-flash", alias="LLM_MODEL")
    llm_timeout_seconds: float = Field(default=30.0, alias="LLM_TIMEOUT_SECONDS")
    phase2_timeout_seconds: int = Field(default=45, alias="PHASE2_TIMEOUT_SECONDS")

    # Additive Phase 5 deployment, gating, rate-limit, and budget controls
    deploy_mode: Literal["dev", "public"] = Field(default="dev", alias="DETONATE_DEPLOY_MODE")
    allow_local: bool = Field(default=True, alias="DETONATE_ALLOW_LOCAL")
    public_url: str = Field(default="", alias="DETONATE_PUBLIC_URL")
    live_enabled: bool = Field(default=False, alias="DETONATE_LIVE_ENABLED")
    daily_detonation_cap: int = Field(default=10, alias="DETONATE_DAILY_DETONATION_CAP")
    daily_prompt_token_cap: int = Field(default=100_000, alias="DETONATE_DAILY_PROMPT_TOKEN_CAP")
    live_timeout_seconds: float = Field(default=60.0, alias="DETONATE_LIVE_TIMEOUT_SECONDS")
    rate_limit_per_min: int = Field(default=6, alias="DETONATE_RATE_LIMIT_PER_MIN")
    retention_days: int = Field(default=7, alias="DETONATE_RETENTION_DAYS")
    baseline_db_path: Path | None = Field(default=None, alias="DETONATE_BASELINE_DB_PATH")
    tls_mode: Literal["http", "auto"] = Field(default="http", alias="DETONATE_TLS_MODE")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        populate_by_name=True,
        extra="ignore",
    )


def get_settings() -> Settings:
    """Load fresh settings from the environment and local .env file."""
    return Settings()
