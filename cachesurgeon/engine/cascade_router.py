"""Sub-millisecond Smart Model Cascade & Local Failover Router."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cachesurgeon.config import classify_local_ollama_model, resolve_model_key

_ROUTINE_HINTS = (
    "format",
    "prettier",
    "lint",
    "rename",
    "summarize",
    "json",
    "commit message",
    "docstring",
    "typo",
    "extract",
)

# Same-family fallback map prevents silent cross-provider prompt/schema breakage
SAME_FAMILY_FALLBACKS: dict[str, str] = {
    # OpenAI — active GPT-6 & GPT-5 families
    "gpt-6.3-astra": "gpt-6.2-sol",
    "gpt-6.2-astra": "gpt-6.2-sol",
    "gpt-6.2-sol": "gpt-6.1-terra",
    "gpt-6-astra": "gpt-6.1-sol",
    "gpt-6.1-sol": "gpt-6.1-terra",
    "gpt-6.1-terra": "gpt-6-luna",
    "gpt-6-sol": "gpt-6-luna",
    "gpt-5.6-sol": "gpt-5.6-terra",
    "gpt-5.6-terra": "gpt-5.6-luna",
    "gpt-5.5": "gpt-5.4-mini",
    "gpt-5.4": "gpt-5.4-mini",
    "gpt-5": "gpt-5-mini",
    "o3": "o4-mini",
    # OpenAI — legacy (retiring 2027-01-14)
    "gpt-4.1": "gpt-4.1-mini",
    "gpt-4o": "gpt-4o-mini",
    # Anthropic — active Claude 5.x & 4.x
    "claude-fable-5-2": "claude-opus-5-5",
    "claude-opus-5-6": "claude-sonnet-5-6",
    "claude-sonnet-5-6": "claude-haiku-5-5",
    "claude-opus-5-5": "claude-sonnet-5-5",
    "claude-sonnet-5-5": "claude-haiku-5-5",
    "claude-opus-5": "claude-sonnet-5",
    "claude-sonnet-5": "claude-haiku-5-5",
    "claude-opus-4-8": "claude-sonnet-4-6",
    "claude-opus-4-7": "claude-sonnet-4-6",
    "claude-opus-4-6": "claude-sonnet-4-6",
    "claude-opus-4-5": "claude-sonnet-4-5",
    "claude-sonnet-4-6": "claude-haiku-4-5",
    "claude-sonnet-4-5": "claude-haiku-4-5",
    # Anthropic — legacy
    "claude-opus-4": "claude-sonnet-4",
    "claude-sonnet-4": "claude-3-5-haiku",
    "claude-3-7-sonnet": "claude-3-5-haiku",
    "claude-3-5-sonnet": "claude-3-5-haiku",
    # Google Gemini
    "gemini-2.5-pro": "gemini-2.5-flash",
    "gemini-4-neon": "gemini-3.8-flash",
    "gemini-4-hydrogen": "gemini-3.8-flash",
}

_FALLBACK_PREFIX_DELIMITERS = ("-", "_", ":", ".", "/")
_SAME_FAMILY_BY_LONGEST_PREFIX: tuple[tuple[str, str], ...] = tuple(
    sorted(SAME_FAMILY_FALLBACKS.items(), key=lambda item: len(item[0]), reverse=True)
)


def _matches_prefix(norm: str, prefix: str) -> bool:
    return (
        norm.startswith(prefix)
        and len(norm) > len(prefix)
        and norm[len(prefix)] in _FALLBACK_PREFIX_DELIMITERS
    )


def same_family_fallback(model: str) -> str | None:
    """Returns a cheaper/higher-quota model within the exact same model family, if one exists."""
    norm = (model or "").strip().lower()
    if not norm:
        return None
    canonical = resolve_model_key(norm)
    if canonical is not None:
        target = SAME_FAMILY_FALLBACKS.get(canonical)
    else:
        target = SAME_FAMILY_FALLBACKS.get(norm)
        if target is None:
            for prefix, candidate in _SAME_FAMILY_BY_LONGEST_PREFIX:
                if _matches_prefix(norm, prefix):
                    target = candidate
                    break
    if target is None or norm == target or _matches_prefix(norm, target):
        return None
    return target


@dataclass(frozen=True)
class RouteDecision:
    original_model: str
    target_model: str
    target_provider: str  # openai | anthropic | ollama
    reason: str
    cascaded: bool = False


class CascadeRouter:
    """Routes requests across OpenAI, Anthropic, and local Ollama with cost-aware cascading."""

    def decide(
        self,
        payload: dict[str, Any],
        incoming_provider: str,
        cascade_mode: str = "local_fallback",
        cheap_cascade_model: str = "gpt-6-luna",
        local_fallback_model: str = "gemma4:e4b",
        route_header: str | None = None,
    ) -> RouteDecision:
        model = str(payload.get("model") or "").strip()
        lower = model.lower()
        is_local, clean_model = classify_local_ollama_model(model)

        # Explicit local Ollama model request (or local open-weight model on OpenAI-compatible path)
        if lower.startswith(("ollama:", "local:")) or (
            incoming_provider == "openai" and is_local
        ):
            return RouteDecision(
                original_model=model,
                target_model=clean_model,
                target_provider="ollama",
                reason="explicit_local_model",
                cascaded=False,
            )

        # Explicit caller override via X-CacheSurgeon-Route header
        if route_header:
            rh = route_header.strip().lower()
            if rh == "local":
                _, fallback_clean = classify_local_ollama_model(local_fallback_model)
                return RouteDecision(
                    original_model=model,
                    target_model=fallback_clean,
                    target_provider="ollama",
                    reason="header_forced_local",
                    cascaded=True,
                )
            if rh == "cheap":
                return RouteDecision(
                    original_model=model,
                    target_model=cheap_cascade_model,
                    target_provider=incoming_provider,
                    reason="header_forced_cheap",
                    cascaded=(cheap_cascade_model != model),
                )

        # Automatic structural complexity cascade for routine tasks
        if cascade_mode == "auto" and incoming_provider == "openai" and model != cheap_cascade_model:
            tools = payload.get("tools") or []
            messages = payload.get("messages")
            msg_count = 0
            last_user = ""
            if isinstance(messages, list):
                msg_count = len(messages)
                for msg in reversed(messages):
                    if isinstance(msg, dict) and msg.get("role") == "user":
                        content = msg.get("content", "")
                        last_user = content if isinstance(content, str) else str(content)
                        break
            else:
                inp = payload.get("input")
                instr = payload.get("instructions")
                instr_len = len(instr) if isinstance(instr, str) else 0
                if isinstance(inp, str):
                    msg_count = 1
                    last_user = inp if instr_len < 500 else ""
                elif isinstance(inp, list):
                    msg_count = len(inp)
                    if instr_len < 500:
                        for item in reversed(inp):
                            if isinstance(item, dict) and item.get("role") == "user":
                                content = item.get("content", "")
                                if isinstance(content, str):
                                    last_user = content
                                elif isinstance(content, list):
                                    last_user = " ".join(
                                        str(p.get("text", "")) for p in content if isinstance(p, dict)
                                    )
                                break

            is_short_routine = (
                msg_count <= 4
                and len(tools) == 0
                and 0 < len(last_user) < 500
                and any(hint in last_user.lower() for hint in _ROUTINE_HINTS)
            )
            if is_short_routine:
                return RouteDecision(
                    original_model=model,
                    target_model=cheap_cascade_model,
                    target_provider="openai",
                    reason="auto_cascade_routine_task",
                    cascaded=True,
                )

        return RouteDecision(
            original_model=model,
            target_model=model,
            target_provider=incoming_provider,
            reason="primary_upstream",
            cascaded=False,
        )
