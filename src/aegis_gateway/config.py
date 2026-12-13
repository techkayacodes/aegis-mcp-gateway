"""Runtime configuration loaded via environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed gateway settings with secure defaults."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = "aegis-mcp-gateway"
    environment: str = "development"
    log_level: str = "INFO"

    # Authentication: empty disables API key enforcement ONLY if explicitly allowed
    api_key: str = Field(default="dev-aegis-key-change-me")
    require_api_key: bool = True

    # Upstream trusted LLM / MCP backend (reachable only over internal Docker/K8s network)
    upstream_llm_url: str = "http://llm-stub:8001"
    upstream_timeout_seconds: float = 5.0

    # SSRF fetch policy
    http_timeout_seconds: float = 5.0
    max_response_bytes: int = 1_048_576  # 1 MiB cap
    max_redirects: int = 3

    # Rate limiting (per client IP per minute)
    rate_limit_per_min: int = 60

    # Comma-separated explicit MCP tool allowlist
    allowed_tools: str = "http_fetch,llm_complete,health_probe"

    @property
    def allowed_tool_set(self) -> frozenset[str]:
        return frozenset(t.strip() for t in self.allowed_tools.split(",") if t.strip())


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
