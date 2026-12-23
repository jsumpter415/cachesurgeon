"""Model/backend compatibility normalizer for cross-provider proxy requests.

Strips unsupported cache parameters, direct-only Anthropic beta flags, incompatible TTLs,
and conflicting sampling parameters before requests reach upstream APIs. Fast-paths to the
original `(payload, headers)` objects whenever no rewrite is required.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

_NON_OPENAI_BACKENDS = frozenset({"bedrock", "vertex", "gemini", "anthropic", "ollama"})
_NON_OPENAI_STREAM_OPTS_BACKENDS = frozenset({"anthropic", "bedrock", "vertex", "gemini"})
_BEDROCK_VERTEX_BACKENDS = frozenset({"bedrock", "vertex"})
_ANTHROPIC_FAMILY_BACKENDS = frozenset({"anthropic", "bedrock", "vertex"})

_OPENAI_NO_RETENTION_RE = re.compile(r"^(?:gpt-4o|gpt-4\.1|o1|o3|o4-mini)(?:[-.]|$)")
_OPENAI_REASONING_RE = re.compile(r"^(?:o1|o3|o4-mini)(?:-|$)")

_PREFIX_STRIP_RE = re.compile(
    r"^(?:(?:bedrock|vertex|gemini):|(?:models/)|(?:(?:us|eu|global|ap)\.)?anthropic\.|publishers/(?:anthropic|google)/models/)",
    re.IGNORECASE,
)

_BEDROCK_VERTEX_STRIP_BETAS = frozenset(
    {
        "prompt-caching-2024-07-31",
        "extended-cache-ttl-2025-04-11",
        "interleaved-thinking-2025-05-14",
        "token-efficient-tools-2025-02-19",
        "mcp-client-2025-04-04",
        "context-1m-2025-08-07",
        "pdfs-2024-09-25",
        "output-128k-2025-02-19",
    }
)
_CLAUDE_3_STRIP_BETAS = frozenset(
    {
        "extended-cache-ttl-2025-04-11",
        "context-1m-2025-08-07",
        "interleaved-thinking-2025-05-14",
    }
)


@dataclass
class CompatNormalizationReport:
    fixes: list[str] = field(default_factory=list)
    dropped_params: list[str] = field(default_factory=list)
    dropped_beta_flags: list[str] = field(default_factory=list)


def _add_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def _base_model_name(model: str) -> str:
    m = (model or "").strip().lower()
    # Peel layered prefixes (e.g. `bedrock:us.anthropic.claude-3-5-sonnet-...`)
    for _ in range(3):
        updated = _PREFIX_STRIP_RE.sub("", m, count=1)
        if updated == m:
            break
        m = updated
    return m


def _downgrade_cache_control_in_block(block: Any) -> tuple[Any, bool]:
    if not isinstance(block, dict):
        return block, False
    cc = block.get("cache_control")
    if not (isinstance(cc, dict) and "ttl" in cc):
        return block, False
    new_block = dict(block)
    new_block["cache_control"] = {"type": "ephemeral"}
    return new_block, True


def _downgrade_cache_control_in_list(items: Any) -> tuple[Any, bool]:
    if not isinstance(items, list):
        return items, False
    changed = False
    new_items: list[Any] | None = None
    for idx, item in enumerate(items):
        updated, item_changed = _downgrade_cache_control_in_block(item)
        if isinstance(item, dict) and isinstance(item.get("content"), list):
            new_content, content_changed = _downgrade_cache_control_in_list(item["content"])
            if content_changed:
                base = dict(updated) if item_changed else dict(item)
                base["content"] = new_content
                updated = base
                item_changed = True
        if item_changed:
            if not changed:
                new_items = list(items[:idx])
                changed = True
        if new_items is not None:
            new_items.append(updated)
    return (new_items if changed and new_items is not None else items), changed


class CompatibilityNormalizer:
    """Normalizes request payloads and headers for backend/model compatibility."""

    def normalize(
        self,
        payload: dict[str, Any],
        headers: dict[str, str],
        *,
        backend: str,
        model: str,
        api_style: str = "chat_completions",
    ) -> tuple[dict[str, Any], dict[str, str], CompatNormalizationReport]:
        del api_style  # Reserved for future endpoint-specific rules.
        report = CompatNormalizationReport()
        b = (backend or "").strip().lower()
        base_model = _base_model_name(model)
        is_claude_3 = "claude-3-" in base_model
        is_openai_reasoning = b == "openai" and bool(_OPENAI_REASONING_RE.match(base_model))

        out_payload = payload
        out_headers = headers

        def _ensure_payload_copy() -> dict[str, Any]:
            nonlocal out_payload
            if out_payload is payload:
                out_payload = dict(payload)
            return out_payload

        def _ensure_headers_copy() -> dict[str, str]:
            nonlocal out_headers
            if out_headers is headers:
                out_headers = dict(headers)
            return out_headers

        # 1. Strip prompt_cache_retention on non-OpenAI backends & unsupported OpenAI models.
        if "prompt_cache_retention" in out_payload and (
            b in _NON_OPENAI_BACKENDS
            or (b == "openai" and _OPENAI_NO_RETENTION_RE.match(base_model))
        ):
            _ensure_payload_copy().pop("prompt_cache_retention", None)
            _add_unique(report.dropped_params, "prompt_cache_retention")
            _add_unique(report.fixes, "stripped_prompt_cache_retention")

        # 2. Sanitize anthropic-beta header (case-insensitive).
        strip_betas: frozenset[str] | None = None
        if b in _BEDROCK_VERTEX_BACKENDS:
            strip_betas = _BEDROCK_VERTEX_STRIP_BETAS
        elif b == "anthropic" and is_claude_3:
            strip_betas = _CLAUDE_3_STRIP_BETAS

        if strip_betas:
            beta_key = next((k for k in out_headers if k.lower() == "anthropic-beta"), None)
            if beta_key is not None:
                raw_flags = [f.strip() for f in (out_headers.get(beta_key) or "").split(",") if f.strip()]
                kept_flags: list[str] = []
                removed_any = False
                for flag in raw_flags:
                    if flag.lower() in strip_betas:
                        removed_any = True
                        _add_unique(report.dropped_beta_flags, flag)
                    else:
                        kept_flags.append(flag)
                if removed_any:
                    hdrs = _ensure_headers_copy()
                    if kept_flags:
                        hdrs[beta_key] = ",".join(kept_flags)
                    else:
                        hdrs.pop(beta_key, None)
                    _add_unique(report.fixes, "stripped_anthropic_beta_flags")

        # 3. Downgrade cache_control.ttl to {"type": "ephemeral"} on Bedrock or Claude 3.x.
        if b == "bedrock" or is_claude_3:
            downgraded = False
            for field_name in ("tools", "system", "messages"):
                val = out_payload.get(field_name)
                if isinstance(val, list):
                    updated_list, changed = _downgrade_cache_control_in_list(val)
                    if changed:
                        _ensure_payload_copy()[field_name] = updated_list
                        downgraded = True
            if downgraded:
                _add_unique(report.fixes, "downgraded_cache_control_ttl")

        # 4. OpenAI reasoning models: strip temperature/top_p and map max_tokens.
        if is_openai_reasoning:
            stripped_sampling = False
            for param in ("temperature", "top_p"):
                if param in out_payload:
                    _ensure_payload_copy().pop(param, None)
                    _add_unique(report.dropped_params, param)
                    stripped_sampling = True
            if stripped_sampling:
                _add_unique(report.fixes, "stripped_reasoning_sampling_params")

            if "max_tokens" in out_payload:
                p = _ensure_payload_copy()
                max_tok = p.pop("max_tokens")
                if "max_completion_tokens" not in p:
                    p["max_completion_tokens"] = max_tok
                _add_unique(report.fixes, "mapped_max_completion_tokens")

        # 5. Anthropic/Bedrock/Vertex extended thinking sampling conflicts.
        if b in _ANTHROPIC_FAMILY_BACKENDS:
            thinking = out_payload.get("thinking")
            if isinstance(thinking, dict) and thinking.get("type") == "enabled":
                conflict = False
                if "top_p" in out_payload:
                    _ensure_payload_copy().pop("top_p", None)
                    _add_unique(report.dropped_params, "top_p")
                    conflict = True
                if "temperature" in out_payload:
                    temp = out_payload["temperature"]
                    is_one = (
                        not isinstance(temp, bool)
                        and isinstance(temp, (int, float))
                        and float(temp) == 1.0
                    )
                    if not is_one:
                        _ensure_payload_copy().pop("temperature", None)
                        _add_unique(report.dropped_params, "temperature")
                        conflict = True
                if conflict:
                    _add_unique(report.fixes, "stripped_thinking_sampling_conflicts")

        # 6. Strip stream_options when not streaming or on non-OpenAI backends.
        if "stream_options" in out_payload and (
            not bool(out_payload.get("stream")) or b in _NON_OPENAI_STREAM_OPTS_BACKENDS
        ):
            _ensure_payload_copy().pop("stream_options", None)
            _add_unique(report.dropped_params, "stream_options")
            _add_unique(report.fixes, "stripped_stream_options")

        # 7. Strip prompt_cache_key on non-OpenAI backends.
        if "prompt_cache_key" in out_payload and b in _NON_OPENAI_BACKENDS:
            _ensure_payload_copy().pop("prompt_cache_key", None)
            _add_unique(report.dropped_params, "prompt_cache_key")
            _add_unique(report.fixes, "stripped_prompt_cache_key")

        if not report.fixes:
            return payload, headers, report
        return out_payload, out_headers, report
