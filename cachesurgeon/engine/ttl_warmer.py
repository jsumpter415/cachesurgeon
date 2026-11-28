"""Smart Net-Savings TTL Cache Warmer.

Prevents idle 5-minute Anthropic / OpenAI / Ollama KV cache expirations during developer
pauses ONLY when mathematically net-positive (cold rebuild cost > keep-alive ping cost).
Tracks gross cache savings minus keep-alive ping spend transparently.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from cachesurgeon.config import lookup_model_price


@dataclass
class TrackedSessionTTL:
    session_id: str
    provider: str
    model: str
    prefix_tokens: int
    ttl_seconds: int
    last_active_ts: float
    pings_sent: int = 0
    gross_saved_usd: float = 0.0
    ping_spend_usd: float = 0.0


@dataclass(frozen=True)
class KeepAliveDecision:
    should_ping: bool
    reason: str
    estimated_cold_rebuild_usd: float
    estimated_ping_usd: float
    projected_net_save_usd: float


class TTLCacheWarmer:
    """Evaluates and accounts for net-positive prompt-cache keep-alive heartbeats."""

    def __init__(self, min_prefix_tokens: int = 8_000, min_roi_ratio: float = 2.0) -> None:
        self.min_prefix_tokens = min_prefix_tokens
        self.min_roi_ratio = min_roi_ratio
        self._sessions: dict[str, TrackedSessionTTL] = {}
        self._total_pings = 0
        self._total_gross_saved_usd = 0.0
        self._total_ping_spend_usd = 0.0

    def observe(
        self,
        session_id: str,
        provider: str,
        model: str,
        prefix_tokens: int,
        ttl_seconds: int = 300,
        now_ts: float | None = None,
    ) -> TrackedSessionTTL:
        now = now_ts if now_ts is not None else time.time()
        existing = self._sessions.get(session_id)
        if existing is not None:
            existing.provider = provider
            existing.model = model
            existing.prefix_tokens = max(prefix_tokens, 0)
            existing.ttl_seconds = ttl_seconds
            existing.last_active_ts = now
            return existing
        entry = TrackedSessionTTL(
            session_id=session_id,
            provider=provider,
            model=model,
            prefix_tokens=max(prefix_tokens, 0),
            ttl_seconds=ttl_seconds,
            last_active_ts=now,
        )
        self._sessions[session_id] = entry
        return entry

    def evaluate_keep_alive(
        self,
        session_id: str,
        now_ts: float | None = None,
    ) -> KeepAliveDecision:
        entry = self._sessions.get(session_id)
        if entry is None:
            return KeepAliveDecision(False, "session_not_tracked", 0.0, 0.0, 0.0)

        if entry.prefix_tokens < self.min_prefix_tokens:
            return KeepAliveDecision(False, "prefix_below_min_threshold", 0.0, 0.0, 0.0)

        now = now_ts if now_ts is not None else time.time()
        idle_s = now - entry.last_active_ts
        trigger_window_s = entry.ttl_seconds * 0.78
        if idle_s < trigger_window_s:
            return KeepAliveDecision(False, "within_fresh_ttl_window", 0.0, 0.0, 0.0)
        if idle_s > entry.ttl_seconds * 1.15:
            return KeepAliveDecision(False, "ttl_already_expired", 0.0, 0.0, 0.0)

        price = lookup_model_price(entry.model)
        # Anthropic cache write is ~1.25x input; OpenAI/Gemini cold prefill is 1.0x input
        write_mult = 1.25 if entry.provider == "anthropic" else 1.0
        cold_rebuild_usd = round((entry.prefix_tokens * price.input_per_m * write_mult) / 1_000_000.0, 6)
        # Micro keep-alive ping reads prefix at cached rate + ~16 output tokens
        ping_usd = round(
            ((entry.prefix_tokens * price.cached_input_per_m) + (16 * price.output_per_m)) / 1_000_000.0,
            6,
        )
        net_save = round(max(0.0, cold_rebuild_usd - ping_usd), 6)

        if cold_rebuild_usd <= 0.0:
            # Local zero-cost Ollama GPU keep-alive is always free to refresh
            return KeepAliveDecision(True, "local_gpu_keep_alive_free", 0.0, 0.0, 0.0)

        if ping_usd > 0 and (cold_rebuild_usd / ping_usd) < self.min_roi_ratio:
            return KeepAliveDecision(False, "roi_below_threshold", cold_rebuild_usd, ping_usd, net_save)

        return KeepAliveDecision(True, "net_positive_ttl_refresh", cold_rebuild_usd, ping_usd, net_save)

    def record_ping(self, session_id: str, decision: KeepAliveDecision, now_ts: float | None = None) -> None:
        entry = self._sessions.get(session_id)
        if entry is None:
            return
        entry.last_active_ts = now_ts if now_ts is not None else time.time()
        entry.pings_sent += 1
        entry.gross_saved_usd = round(entry.gross_saved_usd + decision.estimated_cold_rebuild_usd, 6)
        entry.ping_spend_usd = round(entry.ping_spend_usd + decision.estimated_ping_usd, 6)
        self._total_pings += 1
        self._total_gross_saved_usd = round(self._total_gross_saved_usd + decision.estimated_cold_rebuild_usd, 6)
        self._total_ping_spend_usd = round(self._total_ping_spend_usd + decision.estimated_ping_usd, 6)

    def stats(self) -> dict[str, float | int]:
        net = round(max(0.0, self._total_gross_saved_usd - self._total_ping_spend_usd), 4)
        return {
            "tracked_sessions": len(self._sessions),
            "pings_sent": self._total_pings,
            "gross_ttl_saved_usd": round(self._total_gross_saved_usd, 4),
            "ping_spend_usd": round(self._total_ping_spend_usd, 4),
            "net_ttl_saved_usd": net,
        }
