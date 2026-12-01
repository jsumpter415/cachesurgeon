"""Configuration, guardrail policies, and per-model token pricing registry for CacheSurgeon."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

BreakerAction = Literal["warn", "pivot", "trip"]
SecretMode = Literal["off", "redact", "reversible"]
ToolFirewallMode = Literal["off", "audit", "block"]
CascadeMode = Literal["off", "same_family", "auto", "local_fallback"]
RugPullMode = Literal["off", "audit", "quarantine"]
ProvenanceMode = Literal["off", "audit", "block"]


@dataclass(frozen=True)
class ModelPrice:
    """USD per 1,000,000 tokens for input, cached input, and output."""

    input_per_m: float
    cached_input_per_m: float
    output_per_m: float


MODEL_PRICING: dict[str, ModelPrice] = {
    "gpt-5": ModelPrice(2.50, 0.25, 10.00),
    "gpt-4.1": ModelPrice(2.00, 0.50, 8.00),
    "gpt-4.1-mini": ModelPrice(0.40, 0.10, 1.60),
    "gpt-4o": ModelPrice(2.50, 1.25, 10.00),
    "gpt-4o-mini": ModelPrice(0.15, 0.075, 0.60),
    "o3": ModelPrice(2.00, 0.50, 8.00),
    "o4-mini": ModelPrice(1.10, 0.275, 4.40),
    "claude-sonnet-4": ModelPrice(3.00, 0.30, 15.00),
    "claude-opus-4": ModelPrice(15.00, 1.50, 75.00),
    "claude-3-7-sonnet": ModelPrice(3.00, 0.30, 15.00),
    "claude-3-5-sonnet": ModelPrice(3.00, 0.30, 15.00),
    "claude-3-5-haiku": ModelPrice(0.80, 0.08, 4.00),
    "gemini-2.5-pro": ModelPrice(1.25, 0.31, 10.00),
    "gemini-2.5-flash": ModelPrice(0.15, 0.0375, 0.60),
    "gemini-3.8-flash": ModelPrice(0.20, 0.05, 0.80),
    "gemini-4-hydrogen": ModelPrice(1.50, 0.375, 10.00),
    "gemini-4-neon": ModelPrice(2.50, 0.625, 12.00),
}

DEFAULT_CLOUD_PRICE = ModelPrice(2.50, 0.50, 10.00)
LOCAL_FREE_PRICE = ModelPrice(0.0, 0.0, 0.0)


def lookup_model_price(model: str) -> ModelPrice:
    """Finds the best-matching pricing entry for a model identifier."""
    normalized = (model or "").strip().lower()
    if normalized.startswith(("ollama:", "local:")) or (
        any(tag in normalized for tag in ("gemma4", "llama", "qwen", "deepseek", "mistral"))
        and not any(cloud in normalized for cloud in ("gpt", "claude", "gemini"))
    ):
        return LOCAL_FREE_PRICE
    for prefix, price in MODEL_PRICING.items():
        if normalized == prefix or normalized.startswith(prefix):
            return price
    return DEFAULT_CLOUD_PRICE


def estimate_costs(
    model: str,
    prompt_tokens: int,
    cached_tokens: int,
    completion_tokens: int,
    assumed_unhealed_cached_tokens: int = 0,
    original_model: str | None = None,
    cache_creation_5m_tokens: int = 0,
    cache_creation_1h_tokens: int = 0,
) -> tuple[float, float, float]:
    """Returns (raw_unhealed_usd, actual_usd, saved_usd)."""
    actual_price = lookup_model_price(model)
    raw_price = lookup_model_price(original_model or model)

    c5m = max(0, int(cache_creation_5m_tokens))
    c1h = max(0, int(cache_creation_1h_tokens))
    uncached_actual = max(0, prompt_tokens - cached_tokens - c5m - c1h)
    actual_usd = (
        (uncached_actual * actual_price.input_per_m)
        + (cached_tokens * actual_price.cached_input_per_m)
        + (c5m * actual_price.input_per_m * 1.25)
        + (c1h * actual_price.input_per_m * 2.0)
        + (completion_tokens * actual_price.output_per_m)
    ) / 1_000_000.0

    uncached_raw = max(0, prompt_tokens - assumed_unhealed_cached_tokens)
    raw_usd = (
        (uncached_raw * raw_price.input_per_m)
        + (assumed_unhealed_cached_tokens * raw_price.cached_input_per_m)
        + (completion_tokens * raw_price.output_per_m)
    ) / 1_000_000.0

    saved_usd = max(0.0, raw_usd - actual_usd)
    return round(raw_usd, 6), round(actual_usd, 6), round(saved_usd, 6)


class GuardrailPolicy(BaseModel):
    """Live-configurable protection, caching, routing, and budget rules."""

    prefix_surgeon_enabled: bool = True
    relocate_timestamps: bool = True
    inject_anthropic_cache_control: bool = True
    secret_vault_mode: SecretMode = "reversible"
    redact_pii: bool = True
    tool_firewall_mode: ToolFirewallMode = "block"
    ttl_warmer_enabled: bool = True
    circuit_breaker_enabled: bool = True
    breaker_action: BreakerAction = "pivot"
    loop_repeat_threshold: int = Field(default=3, ge=2, le=20)
    max_session_usd: float = Field(default=5.00, ge=0.05, le=10_000.0)
    cascade_mode: CascadeMode = "same_family"
    cheap_cascade_model: str = "gpt-4.1-mini"
    local_fallback_model: str = "gemma4:e4b"
    local_speed_mode: Literal["turbo", "balanced", "deep"] = "turbo"
    sentinel_enabled: bool = True
    rug_pull_mode: RugPullMode = "quarantine"
    sentinel_auto_repin_benign: bool = True
    provenance_guard_mode: ProvenanceMode = "block"


class CacheSurgeonSettings(BaseModel):
    """Top-level server settings resolved from environment variables or overrides."""

    data_dir: Path = Field(
        default_factory=lambda: Path(
            os.environ.get(
                "CACHESURGEON_DATA_DIR",
                str(Path(__file__).resolve().parent.parent / "data"),
            )
        ).resolve()
    )
    openai_upstream: str = Field(
        default_factory=lambda: os.environ.get(
            "CACHESURGEON_OPENAI_UPSTREAM", "https://api.openai.com/v1"
        ).rstrip("/")
    )
    anthropic_upstream: str = Field(
        default_factory=lambda: os.environ.get(
            "CACHESURGEON_ANTHROPIC_UPSTREAM", "https://api.anthropic.com"
        ).rstrip("/")
    )
    ollama_upstream: str = Field(
        default_factory=lambda: os.environ.get(
            "CACHESURGEON_OLLAMA_UPSTREAM", "http://127.0.0.1:11434/v1"
        ).rstrip("/")
    )
    license_key: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_LICENSE_KEY", "").strip()
    )
    org_name: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_ORG_NAME", "Engineering Team").strip()
    )
    admin_token: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_ADMIN_TOKEN", "").strip()
    )
    proxy_api_keys: list[str] = Field(
        default_factory=lambda: [
            k.strip()
            for k in os.environ.get("CACHESURGEON_PROXY_API_KEYS", "").split(",")
            if k.strip()
        ]
    )
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            o.strip()
            for o in os.environ.get("CACHESURGEON_CORS_ORIGINS", "").split(",")
            if o.strip()
        ]
    )
    webhook_secret: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_WEBHOOK_SECRET", "").strip()
    )
    vendor_private_key_b64: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_VENDOR_PRIVATE_KEY_B64", "").strip()
    )
    resend_api_key: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_RESEND_API_KEY", "").strip()
    )
    email_from: str = Field(
        default_factory=lambda: os.environ.get(
            "CACHESURGEON_EMAIL_FROM", "CacheSurgeon <onboarding@resend.dev>"
        ).strip()
    )
    owner_email: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OWNER_EMAIL", "").strip()
    )
    billing_portal_url: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_BILLING_PORTAL_URL", "").strip()
    )
    policy: GuardrailPolicy = Field(default_factory=GuardrailPolicy)

    @property
    def db_path(self) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        return self.data_dir / "cachesurgeon.db"
