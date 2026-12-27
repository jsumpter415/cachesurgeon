"""Configuration, guardrail policies, and per-model token pricing registry for CacheSurgeon."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

BreakerAction = Literal["warn", "pivot", "trip"]
SecretMode = Literal["off", "redact", "reversible"]
ToolFirewallMode = Literal["off", "audit", "block"]
CascadeMode = Literal["off", "same_family", "auto", "local_fallback"]
RugPullMode = Literal["off", "audit", "quarantine"]
ProvenanceMode = Literal["off", "audit", "block"]
GovernanceProfile = Literal["standard", "regulated_enterprise", "authorized_security_research"]
ToolResultCompactionMode = Literal["off", "audit", "compact"]
ToolResultInjectionMode = Literal["off", "audit", "sanitize"]
CacheWriteEnforcementMode = Literal["off", "warn", "trip"]
SchemaPruningMode = Literal["off", "allowlist", "denylist"]


@dataclass(frozen=True)
class ModelPrice:
    """USD per 1,000,000 tokens for input, cached input, and output."""

    input_per_m: float
    cached_input_per_m: float
    output_per_m: float


MODEL_PRICING: dict[str, ModelPrice] = {
    # OpenAI — active GPT-6 & GPT-5 families (verified Nov 2026)
    "gpt-6.3-astra": ModelPrice(8.00, 0.40, 40.00),
    "gpt-6.2-astra": ModelPrice(8.00, 0.40, 40.00),
    "gpt-6.2-sol": ModelPrice(2.00, 0.10, 10.00),
    "gpt-6-astra": ModelPrice(10.00, 1.00, 50.00),
    "gpt-6.1-sol": ModelPrice(2.00, 0.10, 10.00),
    "gpt-6.1-terra": ModelPrice(1.00, 0.05, 5.00),
    "gpt-6-sol": ModelPrice(2.00, 0.20, 10.00),
    "gpt-6-luna": ModelPrice(0.10, 0.01, 0.50),
    "gpt-5.6-sol": ModelPrice(5.00, 0.50, 30.00),
    "gpt-5.6-terra": ModelPrice(2.00, 0.20, 12.00),
    "gpt-5.6-luna": ModelPrice(0.20, 0.02, 1.20),
    "gpt-5.5": ModelPrice(5.00, 0.50, 30.00),
    "gpt-5.4": ModelPrice(2.50, 0.25, 15.00),
    "gpt-5.4-mini": ModelPrice(0.75, 0.075, 4.50),
    "gpt-5.4-nano": ModelPrice(0.20, 0.02, 1.25),
    "gpt-5": ModelPrice(1.25, 0.125, 10.00),
    "gpt-5-mini": ModelPrice(0.25, 0.025, 2.00),
    "gpt-5-nano": ModelPrice(0.05, 0.005, 0.40),
    "o3": ModelPrice(2.00, 0.50, 8.00),
    "o4-mini": ModelPrice(1.10, 0.275, 4.40),
    # OpenAI — legacy (API shutdown scheduled 2027-01-14; kept for pre-shutdown & replay accuracy)
    "gpt-4.1": ModelPrice(2.00, 0.50, 8.00),
    "gpt-4.1-mini": ModelPrice(0.40, 0.10, 1.60),
    "gpt-4o": ModelPrice(2.50, 1.25, 10.00),
    "gpt-4o-mini": ModelPrice(0.15, 0.075, 0.60),
    # Anthropic — active Claude 5.x & 4.x (verified Nov 2026)
    "claude-fable-5-2": ModelPrice(8.00, 0.80, 40.00),
    "claude-opus-5-6": ModelPrice(4.00, 0.20, 20.00),
    "claude-sonnet-5-6": ModelPrice(2.00, 0.10, 10.00),
    "claude-opus-5-5": ModelPrice(4.00, 0.20, 20.00),
    "claude-sonnet-5-5": ModelPrice(2.00, 0.10, 10.00),
    "claude-haiku-5-5": ModelPrice(0.10, 0.01, 0.50),
    "claude-opus-5": ModelPrice(5.00, 0.50, 25.00),
    "claude-sonnet-5": ModelPrice(2.00, 0.20, 10.00),
    "claude-opus-4-8": ModelPrice(5.00, 0.50, 25.00),
    "claude-opus-4-7": ModelPrice(5.00, 0.50, 25.00),
    "claude-opus-4-6": ModelPrice(5.00, 0.50, 25.00),
    "claude-opus-4-5": ModelPrice(5.00, 0.50, 25.00),
    "claude-sonnet-4-6": ModelPrice(3.00, 0.30, 15.00),
    "claude-sonnet-4-5": ModelPrice(3.00, 0.30, 15.00),
    "claude-haiku-4-5": ModelPrice(1.00, 0.10, 5.00),
    # Anthropic — legacy (Bedrock/Vertex & replay accuracy)
    "claude-sonnet-4": ModelPrice(3.00, 0.30, 15.00),
    "claude-opus-4": ModelPrice(15.00, 1.50, 75.00),
    "claude-3-7-sonnet": ModelPrice(3.00, 0.30, 15.00),
    "claude-3-5-sonnet": ModelPrice(3.00, 0.30, 15.00),
    "claude-3-5-haiku": ModelPrice(0.80, 0.08, 4.00),
    # Google Gemini
    "gemini-2.5-pro": ModelPrice(1.25, 0.31, 10.00),
    "gemini-2.5-flash": ModelPrice(0.15, 0.0375, 0.60),
    "gemini-3.8-flash": ModelPrice(0.20, 0.05, 0.80),
    "gemini-4-hydrogen": ModelPrice(1.50, 0.375, 10.00),
    "gemini-4-neon": ModelPrice(2.50, 0.625, 12.00),
}

_MODEL_PREFIX_DELIMITERS = ("-", "_", ":", ".", "/", "@")
_MODEL_KEYS_BY_LONGEST_PREFIX: tuple[str, ...] = tuple(
    sorted(MODEL_PRICING.keys(), key=len, reverse=True)
)
_PROVIDER_COLON_PREFIXES = ("bedrock:", "vertex:", "gemini:", "google:", "anthropic:", "openai:")
_REGION_DOT_PREFIX_RE = re.compile(r"^(?:global|apac|us|eu|ap|ca|sa|me|af|il)\.")
_MODELS_PATH_PREFIX_RE = re.compile(r"^(?:publishers/[^/]+/)?models/")
_VENDOR_DOT_PREFIX_RE = re.compile(r"^(?:anthropic|google|openai|bedrock|vertex)\.")

DEFAULT_CLOUD_PRICE = ModelPrice(2.50, 0.50, 10.00)
LOCAL_FREE_PRICE = ModelPrice(0.0, 0.0, 0.0)


def _match_model_key(normalized: str) -> str | None:
    if not normalized:
        return None
    if normalized in MODEL_PRICING:
        return normalized
    for prefix in _MODEL_KEYS_BY_LONGEST_PREFIX:
        if (
            normalized.startswith(prefix)
            and len(normalized) > len(prefix)
            and normalized[len(prefix)] in _MODEL_PREFIX_DELIMITERS
        ):
            return prefix
    return None


def resolve_model_key(model: str) -> str | None:
    """Resolves a model identifier to its canonical MODEL_PRICING key via exact or longest delimiter-bounded prefix."""
    normalized = (model or "").strip().lower()
    if not normalized:
        return None
    direct = _match_model_key(normalized)
    if direct is not None:
        return direct

    stripped = normalized
    for prefix in _PROVIDER_COLON_PREFIXES:
        if stripped.startswith(prefix):
            stripped = stripped[len(prefix) :].strip()
            break
    stripped = _MODELS_PATH_PREFIX_RE.sub("", stripped)
    stripped = _REGION_DOT_PREFIX_RE.sub("", stripped)
    stripped = _VENDOR_DOT_PREFIX_RE.sub("", stripped)
    if stripped != normalized:
        return _match_model_key(stripped)
    return None


def classify_local_ollama_model(model: str) -> tuple[bool, str]:
    """Classifies whether a model targets local Ollama and returns (is_local, normalized_target_model)."""
    raw = (model or "").strip()
    lower = raw.lower()
    if lower.startswith("ollama:"):
        return True, raw[len("ollama:") :].strip()
    if lower.startswith("local:"):
        return True, raw[len("local:") :].strip()

    # Provider-namespaced hosted IDs (e.g. 'openai/gpt-oss-20b') stay on the configured
    # cloud upstream unless explicitly prefixed with 'ollama:' or 'local:'.
    if "/" in lower:
        return False, raw

    # Recognize open-weight gpt-oss variants before the general 'gpt' cloud prefix exclusion.
    if lower == "gpt-oss" or lower.startswith(("gpt-oss:", "gpt-oss-", "gpt-oss_")):
        return True, raw

    local_tags = (
        "gemma4",
        "gemma:",
        "gemma-",
        "gemma2",
        "gemma3",
        "llama",
        "qwen",
        "deepseek",
        "mistral",
        "mixtral",
        "phi3",
        "phi4",
        "phi-",
        "codellama",
        "starcoder",
        "devstral",
    )
    cloud_tags = ("gpt", "claude", "gemini", "o1", "o3", "o4")
    if any(tag in lower for tag in local_tags) and not any(cloud in lower for cloud in cloud_tags):
        return True, raw

    return False, raw


def lookup_model_price(model: str) -> ModelPrice:
    """Finds the best-matching pricing entry for a model identifier."""
    is_local, _ = classify_local_ollama_model(model)
    if is_local:
        return LOCAL_FREE_PRICE
    normalized = (model or "").strip().lower()
    key = resolve_model_key(normalized)
    if key is not None:
        return MODEL_PRICING[key]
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
    cheap_cascade_model: str = "gpt-6-luna"
    local_fallback_model: str = "gemma4:e4b"
    local_speed_mode: Literal["turbo", "balanced", "deep"] = "turbo"
    sentinel_enabled: bool = True
    rug_pull_mode: RugPullMode = "quarantine"
    sentinel_auto_repin_benign: bool = True
    provenance_guard_mode: ProvenanceMode = "block"
    governance_profile: GovernanceProfile = "standard"
    failover_on_refusal: bool = True
    refusal_fallback_model: str = ""
    failover_on_overload: bool = True
    tool_result_compaction_mode: ToolResultCompactionMode = "audit"
    tool_result_max_chars: int = Field(default=16_000, ge=500, le=500_000)
    tool_result_injection_mode: ToolResultInjectionMode = "audit"
    max_cache_write_tokens_per_window: int = Field(default=2_000_000, ge=10_000, le=500_000_000)
    cache_write_window_seconds: int = Field(default=300, ge=30, le=86_400)
    cache_write_enforcement_mode: CacheWriteEnforcementMode = "warn"
    schema_pruning_mode: SchemaPruningMode = "off"
    tool_allowlist: list[str] = Field(default_factory=list)
    tool_denylist: list[str] = Field(default_factory=list)
    autopilot_enabled: bool = False
    max_requests_per_minute: int = Field(default=0, ge=0, le=100_000)
    max_usd_per_minute: float = Field(default=0.0, ge=0.0, le=10_000.0)
    max_seat_daily_usd: float = Field(default=0.0, ge=0.0, le=100_000.0)
    read_only_mode: bool = False
    approval_timeout_seconds: float = Field(default=60.0, ge=0.1, le=3600.0)
    tool_result_compact_trailing_only: bool = True
    schema_compact_descriptions: bool = False
    schema_description_max_chars: int = Field(default=240, ge=40, le=4_000)
    custom_policy_hash: str = ""
    max_team_daily_usd: float = Field(default=0.0, ge=0.0, le=1_000_000.0)
    compat_normalizer_enabled: bool = True
    mcp_max_response_bytes: int = Field(default=512_000, ge=4_096, le=50_000_000)
    refusal_sticky_threshold: int = Field(default=2, ge=0, le=20)
    refusal_sticky_ttl_seconds: int = Field(default=1_800, ge=60, le=86_400)
    max_session_tokens: int = Field(default=0, ge=0, le=500_000_000)


def detect_legacy_data_dir(package_root: Path | None = None) -> Path | None:
    """Returns the package-relative legacy data directory if prior ledger/key state exists."""
    legacy_dir = (package_root or Path(__file__).resolve().parent.parent) / "data"
    try:
        if not legacy_dir.is_dir():
            return None
        for marker in ("cachesurgeon.db", "sentinel_node.key"):
            if (legacy_dir / marker).exists():
                return legacy_dir.resolve()
    except OSError:
        return legacy_dir.resolve()
    return None


def resolve_default_data_dir(package_root: Path | None = None) -> Path:
    """Resolves the SQLite/key storage directory, respecting overrides and preserving legacy state."""
    env_dir = os.environ.get("CACHESURGEON_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()

    legacy_dir = detect_legacy_data_dir(package_root=package_root)
    if legacy_dir is not None:
        return legacy_dir

    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data_home:
        return (Path(xdg_data_home).expanduser() / "cachesurgeon").resolve()
    return (Path.home().expanduser() / ".cachesurgeon" / "data").resolve()


def _resolve_policy_file() -> Path | None:
    """Resolves CACHESURGEON_POLICY_FILE if configured."""
    val = os.environ.get("CACHESURGEON_POLICY_FILE", "").strip()
    if val:
        return Path(val).expanduser().resolve()
    return None


def _env_first(*names: str, default: str = "") -> str:
    for name in names:
        val = os.environ.get(name, "").strip()
        if val:
            return val
    return default


def _env_csv(name: str) -> list[str]:
    return [item.strip() for item in os.environ.get(name, "").split(",") if item.strip()]


def _env_kv(name: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in os.environ.get(name, "").split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes")


def _env_json_dict(name: str) -> dict[str, dict[str, Any]]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(k): v for k, v in parsed.items() if isinstance(v, dict)}


def _env_siem_format() -> Literal["generic", "splunk", "datadog", "sentinel"]:
    raw = os.environ.get("CACHESURGEON_SIEM_FORMAT", "generic").strip().lower()
    if raw in ("generic", "splunk", "datadog", "sentinel"):
        return raw  # type: ignore[return-value]
    return "generic"


class CacheSurgeonSettings(BaseModel):
    """Top-level server settings resolved from environment variables or overrides."""

    data_dir: Path = Field(default_factory=resolve_default_data_dir)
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
    origin_secret: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_ORIGIN_SECRET", "").strip()
    )
    policy: GuardrailPolicy = Field(default_factory=GuardrailPolicy)
    policy_file: Path | None = Field(default_factory=_resolve_policy_file)
    policy_profile: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_POLICY_PROFILE", "").strip()
    )
    # Cloud Backends (Bedrock, Vertex AI, Gemini)
    bedrock_region: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_BEDROCK_REGION", "us-east-1").strip()
        or "us-east-1"
    )
    bedrock_regions: list[str] = Field(
        default_factory=lambda: _env_csv("CACHESURGEON_BEDROCK_REGIONS")
    )
    bedrock_endpoint: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_BEDROCK_ENDPOINT", "")
        .strip()
        .rstrip("/")
    )
    bedrock_bearer_token: str = Field(
        default_factory=lambda: _env_first(
            "AWS_BEARER_TOKEN_BEDROCK", "CACHESURGEON_BEDROCK_BEARER_TOKEN"
        )
    )
    aws_access_key_id: str = Field(
        default_factory=lambda: os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
    )
    aws_secret_access_key: str = Field(
        default_factory=lambda: os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
    )
    aws_session_token: str = Field(
        default_factory=lambda: os.environ.get("AWS_SESSION_TOKEN", "").strip()
    )
    vertex_project: str = Field(
        default_factory=lambda: _env_first("CACHESURGEON_VERTEX_PROJECT", "GOOGLE_CLOUD_PROJECT")
    )
    vertex_region: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_VERTEX_REGION", "us-central1").strip()
        or "us-central1"
    )
    vertex_regions: list[str] = Field(
        default_factory=lambda: _env_csv("CACHESURGEON_VERTEX_REGIONS")
    )
    vertex_endpoint: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_VERTEX_ENDPOINT", "")
        .strip()
        .rstrip("/")
    )
    vertex_access_token: str = Field(
        default_factory=lambda: _env_first(
            "CACHESURGEON_VERTEX_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN"
        )
    )
    gemini_upstream: str = Field(
        default_factory=lambda: os.environ.get(
            "CACHESURGEON_GEMINI_UPSTREAM",
            "https://generativelanguage.googleapis.com/v1beta",
        )
        .strip()
        .rstrip("/")
    )
    gemini_api_key: str = Field(
        default_factory=lambda: _env_first("CACHESURGEON_GEMINI_API_KEY", "GEMINI_API_KEY")
    )
    # Telemetry (OTLP & SIEM)
    otlp_endpoint: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OTLP_ENDPOINT", "").strip().rstrip("/")
    )
    otlp_headers: dict[str, str] = Field(
        default_factory=lambda: _env_kv("CACHESURGEON_OTLP_HEADERS")
    )
    siem_webhook_url: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_SIEM_WEBHOOK_URL", "").strip()
    )
    siem_webhook_secret: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_SIEM_WEBHOOK_SECRET", "").strip()
    )
    siem_format: Literal["generic", "splunk", "datadog", "sentinel"] = Field(
        default_factory=_env_siem_format
    )
    # OIDC / JWT & RBAC
    oidc_issuer: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_ISSUER", "").strip()
    )
    oidc_audience: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_AUDIENCE", "").strip()
    )
    oidc_jwks_url: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_JWKS_URL", "").strip()
    )
    oidc_jwks_json: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_JWKS_JSON", "").strip()
    )
    oidc_hs256_secret: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_HS256_SECRET", "").strip()
    )
    oidc_required: bool = Field(
        default_factory=lambda: _env_bool("CACHESURGEON_OIDC_REQUIRED", False)
    )
    oidc_seat_claim: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_SEAT_CLAIM", "email").strip()
        or "email"
    )
    oidc_team_claim: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_TEAM_CLAIM", "team").strip()
        or "team"
    )
    oidc_role_claim: str = Field(
        default_factory=lambda: os.environ.get("CACHESURGEON_OIDC_ROLE_CLAIM", "role").strip()
        or "role"
    )
    proxy_api_key_identities: dict[str, dict[str, Any]] = Field(
        default_factory=lambda: _env_json_dict("CACHESURGEON_PROXY_KEY_MAP")
    )
    team_policies: dict[str, dict[str, Any]] = Field(
        default_factory=lambda: _env_json_dict("CACHESURGEON_TEAM_POLICIES_JSON")
    )

    @property
    def db_path(self) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        return self.data_dir / "cachesurgeon.db"
