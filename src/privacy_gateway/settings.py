from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .models import PrivacyMode


class DeploymentMode(StrEnum):
    LOCAL = "local"
    SERVER = "server"


class Settings(BaseSettings):
    """Gateway API settings for either loopback or private-origin operation."""

    model_config = SettingsConfigDict(env_prefix="PRIVACY_", env_file=".env", extra="ignore")

    deployment_mode: DeploymentMode = DeploymentMode.LOCAL
    host: str = "127.0.0.1"
    port: int = 8787
    mode: PrivacyMode = PrivacyMode.DENY
    backend: str = "opf"
    device: str = "cpu"
    checkpoint: str | None = None
    pseudonym_key: str = "change-me-before-redact-mode"
    gateway_token: str | None = None
    origin_token: str | None = None
    allow_mode_override: bool = False
    audit_path: Path | None = None
    openai_base_url: str = "https://api.openai.com"
    anthropic_base_url: str = "https://api.anthropic.com"
    openai_api_key: str | None = Field(default=None, validation_alias="OPENAI_API_KEY")
    anthropic_api_key: str | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY")
    request_timeout_seconds: float = 600.0
    max_request_bytes: int = 20 * 1024 * 1024
    inference_url: str | None = None
    inference_token: str | None = None
    inference_timeout_seconds: float = 120.0

    @model_validator(mode="after")
    def validate_deployment(self) -> Settings:
        if self.deployment_mode == DeploymentMode.LOCAL:
            if self.host not in {"127.0.0.1", "::1", "localhost"}:
                raise ValueError("The local gateway must bind to a loopback address")
            return self
        if not self.origin_token:
            raise ValueError("PRIVACY_ORIGIN_TOKEN is required in server mode")
        if not self.inference_url or not self.inference_token:
            raise ValueError(
                "PRIVACY_INFERENCE_URL and PRIVACY_INFERENCE_TOKEN are required in server mode"
            )
        if not self.openai_api_key and not self.anthropic_api_key:
            raise ValueError("At least one upstream provider credential is required in server mode")
        return self


class InferenceSettings(BaseSettings):
    """Settings for the model-only service on the private service network."""

    model_config = SettingsConfigDict(env_prefix="INFERENCE_", env_file=".env", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 8790
    backend: str = "opf"
    device: str = "cpu"
    checkpoint: str | None = None
    service_token: str = ""
    max_batch_size: int = 256
    max_text_characters: int = 2_000_000
    preload: bool = True

    @model_validator(mode="after")
    def require_service_token(self) -> InferenceSettings:
        if not self.service_token:
            raise ValueError("INFERENCE_SERVICE_TOKEN is required")
        return self
