"""Cache TTL Metadata Tracker and Passive 5m-vs-1h Analyzer.

In v0.1.0, the runtime observes session TTL metadata only (does not run idle eligibility
checks or send background keep-alive pings); this TTL module retains no prompts or
upstream API keys. Also provides a bounded, metadata-only passive analyzer comparing
observed Anthropic cache usage against conservative projected 5m vs. 1h cohort economics.
"""

from __future__ import annotations

import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any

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
    """Tracks TTL window metadata and evaluates keep-alive eligibility (passive in 0.1.0; sends no pings)."""

    def __init__(
        self,
        min_prefix_tokens: int = 8_000,
        min_roi_ratio: float = 2.0,
        max_sessions: int = 2048,
    ) -> None:
        self.min_prefix_tokens = min_prefix_tokens
        self.min_roi_ratio = min_roi_ratio
        self._max_sessions = max(1, max_sessions)
        self._sessions: OrderedDict[str, TrackedSessionTTL] = OrderedDict()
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
            self._sessions.move_to_end(session_id)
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
        self._sessions.move_to_end(session_id)
        while len(self._sessions) > self._max_sessions:
            self._sessions.popitem(last=False)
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

    def stats(self) -> dict[str, float | int | bool]:
        net = round(max(0.0, self._total_gross_saved_usd - self._total_ping_spend_usd), 4)
        return {
            "mode": "passive_metadata_only",
            "background_pings_enabled": False,
            "tracked_sessions": len(self._sessions),
            "pings_sent": self._total_pings,
            "gross_ttl_saved_usd": round(self._total_gross_saved_usd, 4),
            "ping_spend_usd": round(self._total_ping_spend_usd, 4),
            "net_ttl_saved_usd": net,
        }


@dataclass
class _PrefixEpisode:
    """Metadata-only cache episode for a single isolated Anthropic prefix (no prompt or key stored)."""

    model: str
    prefix_tokens: int
    input_per_m: float
    cached_input_per_m: float
    started_ts: float
    last_seen_ts: float
    returns_within_5m: int = 0
    returns_5m_to_9m: int = 0
    returns_9m_to_60m: int = 0


class PassiveTTLAnalyzer:
    """Bounded, metadata-only passive analyzer comparing Anthropic 5m vs. 1h TTL economics.

    - Retains zero prompts, zero raw credentials, and sends zero background requests.
    - Separates observed actual usage from projected 5m-vs-1h counterfactual cohort costs.
    - Includes matured no-return episodes (so the +0.75x 1h write premium is honestly penalized).
    - Never coerces missing usage data into zero-cost or zero-savings claims.
    """

    FIVE_MIN_S = 300.0
    NINE_MIN_S = 540.0
    ONE_HOUR_S = 3600.0

    def __init__(self, max_prefixes: int = 1024, max_matured_episodes: int = 2048) -> None:
        self._max_prefixes = max(1, max_prefixes)
        self._active: OrderedDict[str, _PrefixEpisode] = OrderedDict()
        self._matured: deque[_PrefixEpisode] = deque(maxlen=max(1, max_matured_episodes))
        self._evicted_unmatured = 0

        # Strictly observed actual usage aggregates (never mixed with projections)
        self._observed_requests = 0
        self._unobserved_or_incomplete_requests = 0
        self._observed_input_tokens = 0
        self._observed_cache_read_tokens = 0
        self._observed_cache_creation_tokens = 0
        self._observed_cache_creation_5m_tokens = 0
        self._observed_cache_creation_1h_tokens = 0
        self._observed_cache_creation_unknown_tokens = 0
        self._unpriced_unknown_tier_requests = 0
        self._observed_known_tier_cache_cost_usd = 0.0
        self._skipped_ambiguous_projection_requests = 0

    def _retire_matured(self, now_ts: float) -> None:
        expired_keys = [
            key
            for key, ep in self._active.items()
            if (now_ts - ep.last_seen_ts) > self.ONE_HOUR_S
        ]
        for key in expired_keys:
            self._matured.append(self._active.pop(key))

    def observe(
        self,
        *,
        provider: str,
        model: str,
        prefix_key: str,
        input_tokens: int,
        cache_read_tokens: int,
        cache_creation_5m_tokens: int,
        cache_creation_1h_tokens: int,
        usage_observed: bool,
        cache_creation_unknown_tokens: int = 0,
        projection_eligible: bool = True,
        now_ts: float | None = None,
    ) -> None:
        """Records metadata from a completed streaming or non-streaming request."""
        if provider != "anthropic":
            return

        now = now_ts if now_ts is not None else time.time()
        self._retire_matured(now)

        if not usage_observed:
            self._unobserved_or_incomplete_requests += 1
            return

        price = lookup_model_price(model)
        c5m = max(0, int(cache_creation_5m_tokens))
        c1h = max(0, int(cache_creation_1h_tokens))
        c_unk = max(0, int(cache_creation_unknown_tokens))
        cread = max(0, int(cache_read_tokens))
        base_in = max(0, int(input_tokens))
        cache_create_total = c5m + c1h + c_unk

        self._observed_requests += 1
        self._observed_input_tokens += base_in
        self._observed_cache_read_tokens += cread
        self._observed_cache_creation_tokens += cache_create_total
        self._observed_cache_creation_5m_tokens += c5m
        self._observed_cache_creation_1h_tokens += c1h
        self._observed_cache_creation_unknown_tokens += c_unk

        if c_unk > 0:
            # Never label assumed unknown-tier dollars as observed cache cost
            self._unpriced_unknown_tier_requests += 1
        else:
            cache_cost = (
                (cread * price.cached_input_per_m)
                + (c5m * price.input_per_m * 1.25)
                + (c1h * price.input_per_m * 2.0)
            ) / 1_000_000.0
            self._observed_known_tier_cache_cost_usd = round(
                self._observed_known_tier_cache_cost_usd + cache_cost, 6
            )

        if price.input_per_m <= 0.0 or (cache_create_total == 0 and cread == 0):
            return

        # Conservative projection: skip ambiguous scope, mixed/unknown TTL, or unsupported breakpoint shape
        if not projection_eligible or c_unk > 0 or (c5m > 0 and c1h > 0):
            self._skipped_ambiguous_projection_requests += 1
            return

        existing = self._active.get(prefix_key)
        if existing is not None:
            gap_s = max(0.0, now - existing.last_seen_ts)
            if gap_s <= self.ONE_HOUR_S:
                if gap_s <= self.FIVE_MIN_S:
                    existing.returns_within_5m += 1
                elif gap_s <= self.NINE_MIN_S:
                    existing.returns_5m_to_9m += 1
                else:
                    existing.returns_9m_to_60m += 1
                existing.last_seen_ts = now
                self._active.move_to_end(prefix_key)
                return
            # Gap > 1h matures the previous episode
            self._matured.append(self._active.pop(prefix_key))

        # Only start a counterfactual episode when a real known-tier cache write was observed
        if (c5m + c1h) <= 0:
            return

        self._active[prefix_key] = _PrefixEpisode(
            model=model,
            prefix_tokens=c5m + c1h,
            input_per_m=price.input_per_m,
            cached_input_per_m=price.cached_input_per_m,
            started_ts=now,
            last_seen_ts=now,
        )
        self._active.move_to_end(prefix_key)
        while len(self._active) > self._max_prefixes:
            _, evicted = self._active.popitem(last=False)
            if (now - evicted.last_seen_ts) > self.ONE_HOUR_S:
                self._matured.append(evicted)
            else:
                self._evicted_unmatured += 1

    def report(self, now_ts: float | None = None) -> dict[str, Any]:
        """Returns strictly separated observed usage and projected 5m-vs-1h matured cohort metrics."""
        now = now_ts if now_ts is not None else time.time()
        self._retire_matured(now)

        matured_count = len(self._matured)
        matured_never_returned = 0
        matured_only_under_5m = 0
        matured_after_5m = 0
        gap_within_5m = 0
        gap_5m_to_9m = 0
        gap_9m_to_60m = 0
        total_5m_usd = 0.0
        total_1h_usd = 0.0

        for ep in self._matured:
            gap_within_5m += ep.returns_within_5m
            gap_5m_to_9m += ep.returns_5m_to_9m
            gap_9m_to_60m += ep.returns_9m_to_60m
            mid_returns = ep.returns_5m_to_9m + ep.returns_9m_to_60m
            if mid_returns > 0:
                matured_after_5m += 1
            elif ep.returns_within_5m > 0:
                matured_only_under_5m += 1
            else:
                matured_never_returned += 1

            write_5m = (ep.prefix_tokens * ep.input_per_m * 1.25) / 1_000_000.0
            write_1h = (ep.prefix_tokens * ep.input_per_m * 2.00) / 1_000_000.0
            read_hit = (ep.prefix_tokens * ep.cached_input_per_m) / 1_000_000.0

            total_5m_usd += write_5m + (ep.returns_within_5m * read_hit) + (mid_returns * write_5m)
            total_1h_usd += write_1h + ((ep.returns_within_5m + mid_returns) * read_hit)

        if matured_count == 0:
            projected_5m: float | None = None
            projected_1h: float | None = None
            projected_delta: float | None = None
        else:
            projected_5m = round(total_5m_usd, 6)
            projected_1h = round(total_1h_usd, 6)
            projected_delta = round(total_5m_usd - total_1h_usd, 6)

        # Only report settled observed cache cost when at least 1 complete observation exists and all tiers are known
        observed_cost_usd: float | None = (
            round(self._observed_known_tier_cache_cost_usd, 6)
            if (self._observed_requests > 0 and self._unpriced_unknown_tier_requests == 0)
            else None
        )

        return {
            "mode": "passive_metadata_only",
            "actual_usage": {
                "observed_requests": self._observed_requests,
                "unobserved_or_incomplete_requests": self._unobserved_or_incomplete_requests,
                "observed_input_tokens": self._observed_input_tokens,
                "observed_cache_read_tokens": self._observed_cache_read_tokens,
                "observed_cache_creation_tokens": self._observed_cache_creation_tokens,
                "observed_cache_creation_5m_tokens": self._observed_cache_creation_5m_tokens,
                "observed_cache_creation_1h_tokens": self._observed_cache_creation_1h_tokens,
                "observed_cache_creation_unknown_tokens": self._observed_cache_creation_unknown_tokens,
                "unpriced_unknown_tier_requests": self._unpriced_unknown_tier_requests,
                "observed_known_tier_cache_cost_usd": observed_cost_usd,
            },
            "projected_5m_vs_1h": {
                "is_projected": True,
                "matured_episodes": matured_count,
                "matured_never_returned_episodes": matured_never_returned,
                "matured_returned_only_under_5m_episodes": matured_only_under_5m,
                "matured_returned_after_5m_episodes": matured_after_5m,
                "pending_maturity_episodes": len(self._active),
                "evicted_unmatured_episodes": self._evicted_unmatured,
                "skipped_ambiguous_requests": self._skipped_ambiguous_projection_requests,
                "observed_return_gaps": {
                    "within_5m": gap_within_5m,
                    "5m_to_9m": gap_5m_to_9m,
                    "9m_to_60m": gap_9m_to_60m,
                },
                "projected_5m_cost_usd": projected_5m,
                "projected_1h_cost_usd": projected_1h,
                "projected_1h_net_savings_vs_5m_usd": projected_delta,
            },
        }
