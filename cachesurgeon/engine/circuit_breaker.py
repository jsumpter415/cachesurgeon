"""Agent-Loop & Denial-of-Wallet Circuit Breaker."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
from collections import OrderedDict, deque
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
    cache_write_tokens_window: int = 0
    cache_write_inflight_estimate: int = 0
    cache_write_tier: str = "normal"  # normal | elevated | warning | exceeded
    cache_write_pct: float = 0.0
    trip_reason: str = ""  # "" | loop_repeat | session_budget | session_token_budget | velocity_spike | seat_daily_budget | cache_write_velocity
    requests_per_minute: int = 0
    usd_per_minute: float = 0.0
    seat_daily_spend_usd: float = 0.0
    session_tokens: int = 0


def _classify_cache_write(effective: int, max_tokens: int) -> tuple[str, float]:
    """Classifies rolling cache-write utilization into normal/elevated/warning/exceeded."""
    if max_tokens <= 0:
        return "normal", 0.0
    eff = max(0, int(effective))
    pct = round((eff / max_tokens) * 100.0, 2)
    if eff >= max_tokens:
        return "exceeded", pct
    if eff * 100 >= max_tokens * 90:
        return "warning", pct
    if eff * 100 >= max_tokens * 75:
        return "elevated", pct
    return "normal", pct


def _extract_latest_signature(payload: dict[str, Any]) -> tuple[str, str]:
    """Extracts a normalized fingerprint of the latest tool call or error turn in the conversation."""
    messages = payload.get("messages")
    recent_parts: list[str] = []
    label = "turn"

    if isinstance(messages, list) and messages:
        # Inspect the last 3 messages for repeating tool calls or repeating tool error outputs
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
            elif role == "assistant":
                content = msg.get("content")
                if isinstance(content, list):
                    names = []
                    for part in content:
                        if isinstance(part, dict) and part.get("type") == "tool_use":
                            tname = str(part.get("name", ""))
                            inp = part.get("input", {})
                            try:
                                inp_s = json.dumps(inp, sort_keys=True, ensure_ascii=False)[:160]
                            except (TypeError, ValueError):
                                inp_s = str(inp)[:160]
                            names.append(f"{tname}:{inp_s}")
                    if names:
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
    else:
        inp = payload.get("input")
        if isinstance(inp, list) and inp:
            for item in inp[-6:]:
                if not isinstance(item, dict):
                    continue
                itype = str(item.get("type", ""))
                if itype in ("function_call", "custom_tool_call"):
                    args_val = item.get("arguments") if itype == "function_call" else item.get("input")
                    call_sig = f"{item.get('name', '')}:{str(args_val or '')[:160]}"
                    label = f"tool_call({call_sig[:80]})"
                    recent_parts.append(label)
                elif itype in ("function_call_output", "custom_tool_call_output"):
                    out_val = item.get("output", "")
                    if isinstance(out_val, list):
                        text = " ".join(
                            str(sub.get("text", "")) for sub in out_val if isinstance(sub, dict)
                        )
                    else:
                        text = str(out_val or "")
                    norm = " ".join(text.lower().split())[:220]
                    if any(err in norm for err in ("error", "exception", "failed", "traceback", "exit code 1")):
                        label = f"tool_error({norm[:70]})"
                        recent_parts.append(norm)

    if not recent_parts:
        return "", ""

    sig = hashlib.sha256("|".join(recent_parts).encode("utf-8")).hexdigest()[:12]
    return sig, label


class CircuitBreaker:
    """Detects runaway autonomous agent loops and enforces hard USD session budgets."""

    def __init__(self, window_size: int = 12, max_sessions: int = 2048) -> None:
        self._window_size = window_size
        self._max_sessions = max(1, max_sessions)
        self._lock = threading.Lock()
        self._fingerprints: OrderedDict[str, deque[str]] = OrderedDict()
        self._session_spend: OrderedDict[str, float] = OrderedDict()
        self._session_tokens: OrderedDict[str, int] = OrderedDict()
        self._cache_write_events: OrderedDict[str, deque[tuple[float, int]]] = OrderedDict()
        self._inflight_cache_writes: dict[str, dict[str, int]] = {}
        self._request_timestamps: OrderedDict[str, deque[float]] = OrderedDict()
        self._spend_events: OrderedDict[str, deque[tuple[float, float]]] = OrderedDict()

    def _evict_lru(self, store: OrderedDict[str, Any]) -> None:
        while len(store) > self._max_sessions:
            store.popitem(last=False)

    def _prune_cache_writes_unlocked(self, session_id: str, cutoff: float) -> int:
        dq = self._cache_write_events.get(session_id)
        if not dq:
            return 0
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        if not dq:
            self._cache_write_events.pop(session_id, None)
            return 0
        return sum(tokens for _, tokens in dq)

    def _insert_cache_write_unlocked(self, session_id: str, ts: float, tokens: int) -> int:
        dq = self._cache_write_events.get(session_id)
        if dq is None:
            dq = deque()
            self._cache_write_events[session_id] = dq
        if not dq or ts >= dq[-1][0]:
            dq.append((ts, tokens))
        else:
            # Keep ascending timestamp order so left-pop pruning remains exact.
            items = list(dq)
            items.append((ts, tokens))
            items.sort(key=lambda item: item[0])
            dq.clear()
            dq.extend(items)
        self._cache_write_events.move_to_end(session_id)
        self._evict_lru(self._cache_write_events)
        return sum(val for _, val in dq)

    def _prune_req_window_unlocked(self, key: str, cutoff: float) -> int:
        dq = self._request_timestamps.get(key)
        if not dq:
            return 0
        while dq and dq[0] < cutoff:
            dq.popleft()
        if not dq:
            self._request_timestamps.pop(key, None)
            return 0
        return len(dq)

    def _prune_spend_window_unlocked(self, key: str, cutoff: float) -> float:
        dq = self._spend_events.get(key)
        if not dq:
            return 0.0
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        if not dq:
            self._spend_events.pop(key, None)
            return 0.0
        return sum(usd for _, usd in dq)

    def _record_req_timestamp_unlocked(self, key: str, ts: float) -> None:
        dq = self._request_timestamps.get(key)
        if dq is None:
            dq = deque()
            self._request_timestamps[key] = dq
        if not dq or ts >= dq[-1]:
            cutoff = ts - 60.0
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(ts)
        else:
            items = sorted([*dq, ts])
            dq.clear()
            dq.extend(items)
        self._request_timestamps.move_to_end(key)
        self._evict_lru(self._request_timestamps)

    def _record_spend_event_unlocked(self, key: str, ts: float, usd: float) -> None:
        dq = self._spend_events.get(key)
        if dq is None:
            dq = deque()
            self._spend_events[key] = dq
        if not dq or ts >= dq[-1][0]:
            cutoff = ts - 60.0
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            dq.append((ts, usd))
        else:
            items = list(dq)
            items.append((ts, usd))
            items.sort(key=lambda item: item[0])
            dq.clear()
            dq.extend(items)
        self._spend_events.move_to_end(key)
        self._evict_lru(self._spend_events)

    def _inflight_sum_unlocked(self, session_id: str, exclude_reservation_id: str = "") -> int:
        bucket = self._inflight_cache_writes.get(session_id)
        if not bucket:
            return 0
        if exclude_reservation_id:
            return sum(v for rid, v in bucket.items() if rid != exclude_reservation_id)
        return sum(bucket.values())

    def hydrate_spend(self, totals: dict[str, float]) -> None:
        """Restores persisted session spend totals from SQLite on startup."""
        with self._lock:
            for session_id, usd in totals.items():
                val = round(max(0.0, float(usd)), 6)
                if val > 0:
                    self._session_spend[session_id] = val
                    self._session_spend.move_to_end(session_id)
            self._evict_lru(self._session_spend)

    def hydrate_tokens(self, totals: dict[str, int]) -> None:
        """Restores persisted cumulative session token totals from SQLite on startup."""
        with self._lock:
            for session_id, total in totals.items():
                val = max(0, int(total))
                if val > 0:
                    self._session_tokens[session_id] = val
                    self._session_tokens.move_to_end(session_id)
            self._evict_lru(self._session_tokens)

    def hydrate_cache_writes(
        self,
        events: dict[str, list[tuple[float, int]]],
        window_seconds: int = 300,
        now_ts: float | None = None,
    ) -> None:
        """Restores rolling cache-write events from SQLite on startup."""
        now = time.time() if now_ts is None else float(now_ts)
        cutoff = now - max(1, int(window_seconds))
        with self._lock:
            for session_id, entries in events.items():
                valid = [
                    (float(ts), int(tokens))
                    for ts, tokens in entries
                    if int(tokens) > 0 and float(ts) >= cutoff
                ]
                if not valid:
                    continue
                valid.sort(key=lambda item: item[0])
                self._cache_write_events[session_id] = deque(valid)
                self._cache_write_events.move_to_end(session_id)
            self._evict_lru(self._cache_write_events)

    def record_cache_write(
        self,
        session_id: str,
        cache_write_tokens: int,
        window_seconds: int = 300,
        now_ts: float | None = None,
    ) -> int:
        """Records observed cache_creation_tokens and returns the updated rolling window total."""
        now = time.time() if now_ts is None else float(now_ts)
        cutoff = now - max(1, int(window_seconds))
        tokens = int(cache_write_tokens)
        with self._lock:
            measured = self._prune_cache_writes_unlocked(session_id, cutoff)
            if tokens <= 0:
                return measured
            return self._insert_cache_write_unlocked(session_id, now, tokens)

    def reserve_inflight_cache_write(
        self,
        session_id: str,
        reservation_id: str,
        estimated_tokens: int,
    ) -> int:
        """Reserves estimated in-flight cache-write tokens for an active request."""
        est = max(0, int(estimated_tokens))
        with self._lock:
            if reservation_id and est > 0:
                bucket = self._inflight_cache_writes.setdefault(session_id, {})
                bucket[reservation_id] = est
            return self._inflight_sum_unlocked(session_id)

    def release_inflight_cache_write(self, session_id: str, reservation_id: str) -> None:
        """Releases a previously reserved in-flight cache-write estimate."""
        with self._lock:
            bucket = self._inflight_cache_writes.get(session_id)
            if bucket is None:
                return
            bucket.pop(reservation_id, None)
            if not bucket:
                self._inflight_cache_writes.pop(session_id, None)

    def get_cache_write_status(
        self,
        session_id: str,
        max_tokens: int,
        window_seconds: int = 300,
        now_ts: float | None = None,
    ) -> tuple[int, int, str, float]:
        """Returns (measured_window_tokens, inflight_estimate, tier, pct_of_max)."""
        now = time.time() if now_ts is None else float(now_ts)
        cutoff = now - max(1, int(window_seconds))
        with self._lock:
            measured = self._prune_cache_writes_unlocked(session_id, cutoff)
            inflight_est = self._inflight_sum_unlocked(session_id)
        tier, pct = _classify_cache_write(measured + inflight_est, max_tokens)
        return measured, inflight_est, tier, pct

    def record_spend(
        self,
        session_id: str,
        usd: float,
        principal_id: str = "",
        now_ts: float | None = None,
    ) -> float:
        amount = max(0.0, usd)
        now = time.time() if now_ts is None else float(now_ts)
        with self._lock:
            total = round(self._session_spend.get(session_id, 0.0) + amount, 6)
            self._session_spend[session_id] = total
            self._session_spend.move_to_end(session_id)
            self._evict_lru(self._session_spend)
            self._record_spend_event_unlocked(session_id, now, amount)
            if principal_id:
                self._record_spend_event_unlocked(f"principal:{principal_id}", now, amount)
            return total

    def get_spend(self, session_id: str) -> float:
        with self._lock:
            if session_id in self._session_spend:
                self._session_spend.move_to_end(session_id)
                return self._session_spend[session_id]
            return 0.0

    def record_tokens(self, session_id: str, total_tokens: int) -> int:
        amount = max(0, int(total_tokens))
        with self._lock:
            total = self._session_tokens.get(session_id, 0) + amount
            self._session_tokens[session_id] = total
            self._session_tokens.move_to_end(session_id)
            self._evict_lru(self._session_tokens)
            return total

    def get_tokens(self, session_id: str) -> int:
        with self._lock:
            if session_id in self._session_tokens:
                self._session_tokens.move_to_end(session_id)
                return self._session_tokens[session_id]
            return 0

    def reset_session(self, session_id: str) -> None:
        with self._lock:
            self._fingerprints.pop(session_id, None)
            self._session_spend.pop(session_id, None)
            self._session_tokens.pop(session_id, None)
            self._cache_write_events.pop(session_id, None)
            self._inflight_cache_writes.pop(session_id, None)
            self._request_timestamps.pop(session_id, None)
            self._spend_events.pop(session_id, None)

    def evaluate(
        self,
        payload: dict[str, Any],
        session_id: str = "default",
        enabled: bool = True,
        action: str = "pivot",
        repeat_threshold: int = 3,
        max_session_usd: float = 5.0,
        persisted_spend: float = 0.0,
        loop_session_id: str | None = None,
        max_cache_write_tokens_per_window: int = 0,
        cache_write_window_seconds: int = 300,
        cache_write_enforcement_mode: str = "warn",
        estimated_request_cache_write_tokens: int = 0,
        reservation_id: str = "",
        now_ts: float | None = None,
        principal_id: str = "",
        max_requests_per_minute: int = 0,
        max_usd_per_minute: float = 0.0,
        max_seat_daily_usd: float = 0.0,
        persisted_seat_daily_spend: float = 0.0,
        max_session_tokens: int = 0,
        persisted_tokens: int = 0,
    ) -> tuple[dict[str, Any], BreakerVerdict]:
        loop_key = loop_session_id or session_id
        cw_measured = 0
        cw_inflight = 0
        cw_tier = "normal"
        cw_pct = 0.0
        eff_rpm = 0
        eff_usd_pm = 0.0
        admitted_rpm = 0
        with self._lock:
            spend = self._session_spend.get(session_id, 0.0)
            tokens_used = self._session_tokens.get(session_id, 0)
            if persisted_spend > spend:
                spend = persisted_spend
                self._session_spend[session_id] = spend
            if persisted_tokens > tokens_used:
                tokens_used = int(persisted_tokens)
                self._session_tokens[session_id] = tokens_used
            if session_id in self._session_spend:
                self._session_spend.move_to_end(session_id)
                self._evict_lru(self._session_spend)
            if session_id in self._session_tokens:
                self._session_tokens.move_to_end(session_id)
                self._evict_lru(self._session_tokens)
            if not enabled:
                return payload, BreakerVerdict(session_spend_usd=spend, session_tokens=tokens_used)

            # 1. Hard USD Denial-of-Wallet ceiling always trips regardless of loop state
            if spend >= max_session_usd:
                return payload, BreakerVerdict(
                    triggered=True,
                    action="trip",
                    reason=f"Session spend (${spend:.4f}) reached hard cap (${max_session_usd:.2f}).",
                    session_spend_usd=spend,
                    trip_reason="session_budget",
                    seat_daily_spend_usd=persisted_seat_daily_spend,
                    session_tokens=tokens_used,
                )

            # 1b. Optional cumulative session token ceiling (guards subscription/low-cost plans)
            if max_session_tokens > 0 and tokens_used >= max_session_tokens:
                return payload, BreakerVerdict(
                    triggered=True,
                    action="trip",
                    reason=(
                        f"Session tokens ({tokens_used:,}) reached hard cap "
                        f"({max_session_tokens:,})."
                    ),
                    session_spend_usd=spend,
                    trip_reason="session_token_budget",
                    seat_daily_spend_usd=persisted_seat_daily_spend,
                    session_tokens=tokens_used,
                )

            # 2. Rolling 24h seat/principal daily budget ceiling
            if max_seat_daily_usd > 0 and persisted_seat_daily_spend >= max_seat_daily_usd:
                return payload, BreakerVerdict(
                    triggered=True,
                    action="trip",
                    reason=(
                        f"Seat daily spend (${persisted_seat_daily_spend:.4f}) reached "
                        f"24h cap (${max_seat_daily_usd:.2f})."
                    ),
                    session_spend_usd=spend,
                    trip_reason="seat_daily_budget",
                    seat_daily_spend_usd=persisted_seat_daily_spend,
                )

            # 3. Sliding 60s velocity spike (RPM and USD/min) across session and principal
            now = time.time() if now_ts is None else float(now_ts)
            cutoff_60 = now - 60.0
            princ_key = f"principal:{principal_id}" if principal_id else ""
            sess_rpm = self._prune_req_window_unlocked(session_id, cutoff_60)
            princ_rpm = self._prune_req_window_unlocked(princ_key, cutoff_60) if princ_key else 0
            sess_usd_pm = self._prune_spend_window_unlocked(session_id, cutoff_60)
            princ_usd_pm = self._prune_spend_window_unlocked(princ_key, cutoff_60) if princ_key else 0.0
            eff_rpm = max(sess_rpm, princ_rpm)
            eff_usd_pm = round(max(sess_usd_pm, princ_usd_pm), 6)

            if max_requests_per_minute > 0 and eff_rpm >= max_requests_per_minute:
                return payload, BreakerVerdict(
                    triggered=True,
                    action="trip",
                    reason=(
                        f"Request velocity ({eff_rpm} RPM) reached cap "
                        f"({max_requests_per_minute} RPM)."
                    ),
                    session_spend_usd=spend,
                    trip_reason="velocity_spike",
                    requests_per_minute=eff_rpm,
                    usd_per_minute=eff_usd_pm,
                    seat_daily_spend_usd=persisted_seat_daily_spend,
                    session_tokens=tokens_used,
                )

            if max_usd_per_minute > 0 and eff_usd_pm >= max_usd_per_minute:
                return payload, BreakerVerdict(
                    triggered=True,
                    action="trip",
                    reason=(
                        f"Spend velocity (${eff_usd_pm:.4f}/min) reached USD/min burn-rate cap "
                        f"(${max_usd_per_minute:.2f}/min)."
                    ),
                    session_spend_usd=spend,
                    trip_reason="velocity_spike",
                    requests_per_minute=eff_rpm,
                    usd_per_minute=eff_usd_pm,
                    seat_daily_spend_usd=persisted_seat_daily_spend,
                    session_tokens=tokens_used,
                )

            # 4. Cache-Write Velocity Breaker (rolling window + atomic in-flight reservation)
            mode = (cache_write_enforcement_mode or "warn").strip().lower()
            cw_active = mode != "off" and max_cache_write_tokens_per_window > 0
            cw_est = max(0, int(estimated_request_cache_write_tokens))
            inflight_existing = 0
            if cw_active:
                window_secs = max(1, int(cache_write_window_seconds))
                cutoff = now - window_secs
                cw_measured = self._prune_cache_writes_unlocked(session_id, cutoff)
                inflight_existing = self._inflight_sum_unlocked(
                    session_id, exclude_reservation_id=reservation_id
                )
                projected = cw_measured + inflight_existing + cw_est
                cw_tier, cw_pct = _classify_cache_write(
                    projected, max_cache_write_tokens_per_window
                )
                if projected >= max_cache_write_tokens_per_window and mode == "trip":
                    return payload, BreakerVerdict(
                        triggered=True,
                        action="trip",
                        reason=(
                            f"Session cache-write velocity ({projected:,} tokens / {window_secs}s) "
                            f"exceeded cap ({max_cache_write_tokens_per_window:,})."
                        ),
                        session_spend_usd=spend,
                        cache_write_tokens_window=cw_measured,
                        cache_write_inflight_estimate=inflight_existing,
                        cache_write_tier="exceeded",
                        cache_write_pct=cw_pct,
                        trip_reason="cache_write_velocity",
                        requests_per_minute=eff_rpm,
                        usd_per_minute=eff_usd_pm,
                        seat_daily_spend_usd=persisted_seat_daily_spend,
                        session_tokens=tokens_used,
                    )
                cw_inflight = inflight_existing

            # 5. Sliding-window semantic loop detection (scoped by loop_key, independent of spend owner)
            sig, label = _extract_latest_signature(payload)
            repeats = 0
            if sig:
                if loop_key.startswith("anonymous-"):
                    # Single-use anonymous request IDs cannot match a later turn; avoid LRU churn.
                    repeats = 1
                else:
                    window = self._fingerprints.get(loop_key)
                    if window is None:
                        window = deque(maxlen=self._window_size)
                        self._fingerprints[loop_key] = window
                    self._fingerprints.move_to_end(loop_key)
                    self._evict_lru(self._fingerprints)
                    window.append(sig)
                    repeats = sum(1 for item in window if item == sig)

            loop_triggered = bool(sig and repeats >= repeat_threshold)
            loop_will_trip = bool(loop_triggered and action not in ("pivot", "warn"))
            if cw_active and not loop_will_trip and reservation_id and cw_est > 0:
                self._inflight_cache_writes.setdefault(session_id, {})[reservation_id] = cw_est
                cw_inflight = inflight_existing + cw_est

            # 6. Record admitted request timestamp into sliding 60s velocity windows
            if not loop_will_trip:
                self._record_req_timestamp_unlocked(session_id, now)
                if princ_key:
                    self._record_req_timestamp_unlocked(princ_key, now)
                admitted_rpm = eff_rpm + 1
            else:
                admitted_rpm = eff_rpm

        if not sig:
            return payload, BreakerVerdict(
                session_spend_usd=spend,
                cache_write_tokens_window=cw_measured,
                cache_write_inflight_estimate=cw_inflight,
                cache_write_tier=cw_tier,
                cache_write_pct=cw_pct,
                requests_per_minute=admitted_rpm,
                usd_per_minute=eff_usd_pm,
                seat_daily_spend_usd=persisted_seat_daily_spend,
                session_tokens=tokens_used,
            )

        if repeats < repeat_threshold:
            return payload, BreakerVerdict(
                repeat_count=repeats,
                session_spend_usd=spend,
                fingerprint=sig,
                cache_write_tokens_window=cw_measured,
                cache_write_inflight_estimate=cw_inflight,
                cache_write_tier=cw_tier,
                cache_write_pct=cw_pct,
                requests_per_minute=admitted_rpm,
                usd_per_minute=eff_usd_pm,
                seat_daily_spend_usd=persisted_seat_daily_spend,
                session_tokens=tokens_used,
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
            elif isinstance(pivoted.get("input"), list):
                pivoted["input"].append(
                    {"role": "user", "content": [{"type": "input_text", "text": pivot_directive}]}
                )
            elif isinstance(pivoted.get("input"), str):
                pivoted["input"] = pivoted["input"] + "\n\n" + pivot_directive
            return pivoted, BreakerVerdict(
                triggered=True,
                action="pivot",
                reason=reason,
                repeat_count=repeats,
                session_spend_usd=spend,
                fingerprint=sig,
                cache_write_tokens_window=cw_measured,
                cache_write_inflight_estimate=cw_inflight,
                cache_write_tier=cw_tier,
                cache_write_pct=cw_pct,
                trip_reason="loop_repeat",
                requests_per_minute=admitted_rpm,
                usd_per_minute=eff_usd_pm,
                seat_daily_spend_usd=persisted_seat_daily_spend,
                session_tokens=tokens_used,
            )

        return payload, BreakerVerdict(
            triggered=True,
            action=action if action in ("warn", "trip") else "trip",
            reason=reason,
            repeat_count=repeats,
            session_spend_usd=spend,
            fingerprint=sig,
            cache_write_tokens_window=cw_measured,
            cache_write_inflight_estimate=cw_inflight,
            cache_write_tier=cw_tier,
            cache_write_pct=cw_pct,
            trip_reason="loop_repeat",
            requests_per_minute=admitted_rpm,
            usd_per_minute=eff_usd_pm,
            seat_daily_spend_usd=persisted_seat_daily_spend,
            session_tokens=tokens_used,
        )
