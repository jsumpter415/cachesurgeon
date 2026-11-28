"""Agent-Loop & Denial-of-Wallet Circuit Breaker."""

from __future__ import annotations

import copy
import hashlib
import json
from collections import deque
from dataclasses import dataclass
from typing import Any


@dataclass
class BreakerVerdict:
    triggered: bool = False
    action: str = "allow"  # allow | warn | pivot | trip
    reason: str = ""
    repeat_count: int = 0
    session_spend_usd: float = 0.0
    fingerprint: str = ""


def _extract_latest_signature(payload: dict[str, Any]) -> tuple[str, str]:
    """Extracts a normalized fingerprint of the latest tool call or error turn in the conversation."""
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        return "", ""

    # Inspect the last 3 messages for repeating tool calls or repeating tool error outputs
    recent_parts: list[str] = []
    label = "turn"
    for msg in messages[-3:]:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role", ""))
        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls:
            names = []
            for tc in tool_calls:
                fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                names.append(f"{fn.get('name', '')}:{str(fn.get('arguments', ''))[:160]}")
            label = f"tool_call({','.join(names)[:80]})"
            recent_parts.append(label)
        elif role == "tool":
            content = str(msg.get("content", ""))
            # Normalize line numbers & hex addresses so identical errors fingerprint together
            norm = " ".join(content.lower().split())[:220]
            if any(err in norm for err in ("error", "exception", "failed", "traceback", "exit code 1")):
                label = f"tool_error({norm[:70]})"
                recent_parts.append(norm)
        elif role == "user":
            content = msg.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "tool_result":
                        text = str(part.get("content", ""))
                        norm = " ".join(text.lower().split())[:220]
                        if part.get("is_error") or "error" in norm or "failed" in norm:
                            label = f"anthropic_tool_error({norm[:70]})"
                            recent_parts.append(norm)

    if not recent_parts:
        return "", ""

    sig = hashlib.sha256("|".join(recent_parts).encode("utf-8")).hexdigest()[:12]
    return sig, label


class CircuitBreaker:
    """Detects runaway autonomous agent loops and enforces hard USD session budgets."""

    def __init__(self, window_size: int = 12) -> None:
        self._window_size = window_size
        self._fingerprints: dict[str, deque[str]] = {}
        self._session_spend: dict[str, float] = {}

    def record_spend(self, session_id: str, usd: float) -> float:
        total = round(self._session_spend.get(session_id, 0.0) + max(0.0, usd), 6)
        self._session_spend[session_id] = total
        return total

    def get_spend(self, session_id: str) -> float:
        return self._session_spend.get(session_id, 0.0)

    def reset_session(self, session_id: str) -> None:
        self._fingerprints.pop(session_id, None)
        self._session_spend.pop(session_id, None)

    def evaluate(
        self,
        payload: dict[str, Any],
        session_id: str = "default",
        enabled: bool = True,
        action: str = "pivot",
        repeat_threshold: int = 3,
        max_session_usd: float = 5.0,
    ) -> tuple[dict[str, Any], BreakerVerdict]:
        spend = self.get_spend(session_id)
        if not enabled:
            return payload, BreakerVerdict(session_spend_usd=spend)

        # 1. Hard USD Denial-of-Wallet ceiling always trips regardless of loop state
        if spend >= max_session_usd:
            return payload, BreakerVerdict(
                triggered=True,
                action="trip",
                reason=f"Session spend (${spend:.4f}) reached hard cap (${max_session_usd:.2f}).",
                session_spend_usd=spend,
            )

        # 2. Sliding-window semantic loop detection
        sig, label = _extract_latest_signature(payload)
        if not sig:
            return payload, BreakerVerdict(session_spend_usd=spend)

        window = self._fingerprints.setdefault(session_id, deque(maxlen=self._window_size))
        window.append(sig)
        repeats = sum(1 for item in window if item == sig)

        if repeats < repeat_threshold:
            return payload, BreakerVerdict(
                repeat_count=repeats,
                session_spend_usd=spend,
                fingerprint=sig,
            )

        reason = (
            f"Runaway loop detected ({repeats}x repeated signature {sig}: {label})."
        )
        if action == "pivot":
            pivoted = copy.deepcopy(payload)
            pivot_directive = (
                f"[CACHESURGEON CIRCUIT BREAKER — LOOP PIVOT] You have repeated the same "
                f"failing tool action {repeats} times ({label}). STOP repeating this call. "
                "Step back, diagnose the root cause from first principles, and try a fundamentally "
                "different strategy or report the blocker concisely."
            )
            msgs = pivoted.get("messages")
            if isinstance(msgs, list):
                msgs.append({"role": "user", "content": pivot_directive})
            return pivoted, BreakerVerdict(
                triggered=True,
                action="pivot",
                reason=reason,
                repeat_count=repeats,
                session_spend_usd=spend,
                fingerprint=sig,
            )

        return payload, BreakerVerdict(
            triggered=True,
            action=action if action in ("warn", "trip") else "trip",
            reason=reason,
            repeat_count=repeats,
            session_spend_usd=spend,
            fingerprint=sig,
        )
