"""Sub-millisecond Smart Model Cascade & Local Failover Router."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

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
    "gpt-5": "gpt-4.1",
    "gpt-4.1": "gpt-4.1-mini",
    "gpt-4o": "gpt-4o-mini",
    "o3": "o4-mini",
    "claude-opus-4": "claude-sonnet-4",
    "claude-sonnet-4": "claude-3-5-haiku",
    "claude-3-7-sonnet": "claude-3-5-haiku",
    "claude-3-5-sonnet": "claude-3-5-haiku",
    "gemini-2.5-pro": "gemini-2.5-flash",
    "gemini-4-neon": "gemini-3.8-flash",
    "gemini-4-hydrogen": "gemini-3.8-flash",
}


def same_family_fallback(model: str) -> str | None:
    """Returns a cheaper/higher-quota model within the exact same model family, if one exists."""
    norm = (model or "").strip().lower()
    for prefix, target in SAME_FAMILY_FALLBACKS.items():
        if norm == prefix or norm.startswith(prefix):
            return target
    return None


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
        cheap_cascade_model: str = "gpt-4.1-mini",
        local_fallback_model: str = "gemma4:e4b",
        route_header: str | None = None,
    ) -> RouteDecision:
        model = str(payload.get("model") or "").strip()
        lower = model.lower()

        # Explicit local Ollama model request
        if lower.startswith("ollama:") or (
            incoming_provider == "openai"
            and any(k in lower for k in ("gemma4", "llama", "qwen", "mistral", "deepseek"))
            and not any(c in lower for c in ("gpt", "claude", "gemini", "o1", "o3", "o4"))
        ):
            clean = model.removeprefix("ollama:")
            return RouteDecision(
                original_model=model,
                target_model=clean,
                target_provider="ollama",
                reason="explicit_local_model",
                cascaded=False,
            )

        # Explicit caller override via X-CacheSurgeon-Route header
        if route_header:
            rh = route_header.strip().lower()
            if rh == "local":
                return RouteDecision(
                    original_model=model,
                    target_model=local_fallback_model.removeprefix("ollama:"),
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
            messages = payload.get("messages") or []
            tools = payload.get("tools") or []
            last_user = ""
            for msg in reversed(messages):
                if isinstance(msg, dict) and msg.get("role") == "user":
                    content = msg.get("content", "")
                    last_user = content if isinstance(content, str) else str(content)
                    break

            is_short_routine = (
                len(messages) <= 4
                and len(tools) == 0
                and len(last_user) < 500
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
