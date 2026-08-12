from __future__ import annotations

from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .models import PrivacyMode


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PRIVACY_", env_file=".env", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 8787
    mode: PrivacyMode = PrivacyMode.DENY
    backend: str = "opf"
    device: str = "cpu"
    checkpoint: str | None = None
    pseudonym_key: str = "change-me-before-redact-mode"
    gateway_token: str | None = None
    allow_mode_override: bool = False
    audit_path: Path | None = None
    openai_base_url: str = "https://api.openai.com"
    anthropic_base_url: str = "https://api.anthropic.com"
    openai_api_key: str | None = Field(default=None, validation_alias="OPENAI_API_KEY")
    anthropic_api_key: str | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY")
    request_timeout_seconds: float = 600.0
    max_request_bytes: int = 20 * 1024 * 1024

    @field_validator("host")
    @classmethod
    def loopback_only(cls, value: str) -> str:
        if value not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("The gateway must bind to a loopback address")
        return value
