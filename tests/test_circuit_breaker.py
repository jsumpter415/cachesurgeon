"""Tests for CircuitBreaker semantic loop detection, pivot injection, and USD budget trip."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from cachesurgeon.engine.circuit_breaker import BreakerVerdict, CircuitBreaker
from cachesurgeon.storage.ledger import TelemetryLedger


def _failing_turn_payload() -> dict:
    return {
        "model": "gpt-4.1",
        "messages": [
            {
                "role": "assistant",
                "tool_calls": [
                    {"function": {"name": "run_tests", "arguments": '{"cmd": "pytest"}'}}
                ],
            },
            {
                "role": "tool",
                "content": "FAILED tests/test_billing.py - AssertionError: expected 108.25",
            },
        ],
    }


def test_circuit_breaker_pivots_on_repeating_loop() -> None:
    breaker = CircuitBreaker()
    for i in range(2):
        _, verdict = breaker.evaluate(
            _failing_turn_payload(),
            session_id="loop1",
            action="pivot",
            repeat_threshold=3,
        )
        assert verdict.triggered is False
        assert verdict.repeat_count == i + 1

    pivoted, verdict = breaker.evaluate(
        _failing_turn_payload(),
        session_id="loop1",
        action="pivot",
        repeat_threshold=3,
    )
    assert verdict.triggered is True
    assert verdict.action == "pivot"
    assert "LOOP PIVOT" in pivoted["messages"][-1]["content"]


def test_circuit_breaker_trips_hard_on_session_budget_cap() -> None:
    breaker = CircuitBreaker()
    breaker.record_spend("whale1", 5.05)

    _, verdict = breaker.evaluate(
        {"messages": [{"role": "user", "content": "Keep going"}]},
        session_id="whale1",
        action="pivot",
        max_session_usd=5.00,
    )
    assert verdict.triggered is True
    assert verdict.action == "trip"
    assert "hard cap" in verdict.reason


def test_circuit_breaker_bounded_lru_and_restart_spend_hydration(tmp_path) -> None:
    from cachesurgeon.config import CacheSurgeonSettings
    from cachesurgeon.proxy.server import CacheSurgeonRuntime

    breaker = CircuitBreaker(max_sessions=3)
    for i in range(5):
        breaker.record_spend(f"s{i}", 1.25)
    assert len(breaker._session_spend) == 3
    assert breaker.get_spend("s0") == 0.0
    assert breaker.get_spend("s4") == 1.25

    # Persist real spend in SQLite, then boot a fresh runtime to confirm hydration survives restart
    settings = CacheSurgeonSettings(data_dir=tmp_path / "data")
    rt1 = CacheSurgeonRuntime(settings)
    rt1.ledger.record_request(
        {"session_id": "persisted-sess", "actual_cost_usd": 4.50, "is_demo": False}
    )
    rt1.ledger.record_request(
        {"session_id": "demo-sess", "actual_cost_usd": 99.00, "is_demo": True}
    )

    rt2 = CacheSurgeonRuntime(settings)
    assert rt2.breaker.get_spend("persisted-sess") == 4.50
    assert rt2.breaker.get_spend("demo-sess") == 0.0


def test_breaker_verdict_backwards_compatible_defaults() -> None:
    v = BreakerVerdict()
    assert v.cache_write_tokens_window == 0
    assert v.cache_write_inflight_estimate == 0
    assert v.cache_write_tier == "normal"
    assert v.cache_write_pct == 0.0


@pytest.mark.parametrize(
    ("measured", "inflight", "expected_tier", "expected_pct"),
    [
        (740, 0, "normal", 74.0),
        (750, 0, "elevated", 75.0),
        (600, 150, "elevated", 75.0),
        (900, 0, "warning", 90.0),
        (700, 200, "warning", 90.0),
        (1000, 0, "exceeded", 100.0),
        (800, 350, "exceeded", 115.0),
    ],
)
def test_cache_write_tiers_at_boundaries(
    measured: int, inflight: int, expected_tier: str, expected_pct: float
) -> None:
    breaker = CircuitBreaker()
    now = 1_700_000_000.0
    if measured:
        breaker.record_cache_write("sess-tier", measured, window_seconds=300, now_ts=now)
    if inflight:
        breaker.reserve_inflight_cache_write("sess-tier", "r1", inflight)

    got_measured, got_inflight, tier, pct = breaker.get_cache_write_status(
        "sess-tier", max_tokens=1000, window_seconds=300, now_ts=now
    )
    assert got_measured == measured
    assert got_inflight == inflight
    assert tier == expected_tier
    assert pct == pytest.approx(expected_pct)


def test_cache_write_window_expiration_and_lru() -> None:
    breaker = CircuitBreaker(max_sessions=3)
    t0 = 1_700_000_000.0

    assert breaker.record_cache_write("s-exp", 400, window_seconds=300, now_ts=t0) == 400
    assert breaker.record_cache_write("s-exp", 350, window_seconds=300, now_ts=t0 + 100.0) == 750

    m1, _, tier1, _ = breaker.get_cache_write_status("s-exp", 1000, window_seconds=300, now_ts=t0 + 299.0)
    assert m1 == 750
    assert tier1 == "elevated"

    # First event expires after 300s; second event remains
    m2, _, tier2, _ = breaker.get_cache_write_status("s-exp", 1000, window_seconds=300, now_ts=t0 + 301.0)
    assert m2 == 350
    assert tier2 == "normal"

    # Both events expire after 401s
    m3, _, tier3, pct3 = breaker.get_cache_write_status("s-exp", 1000, window_seconds=300, now_ts=t0 + 401.0)
    assert m3 == 0
    assert tier3 == "normal"
    assert pct3 == 0.0

    # Bounded LRU eviction on _cache_write_events
    for i in range(5):
        breaker.record_cache_write(f"lru-{i}", 100, window_seconds=300, now_ts=t0 + i)
    assert len(breaker._cache_write_events) == 3
    assert breaker.get_cache_write_status("lru-0", 1000, window_seconds=300, now_ts=t0 + 10)[0] == 0
    assert breaker.get_cache_write_status("lru-4", 1000, window_seconds=300, now_ts=t0 + 10)[0] == 100


def test_cache_write_warn_vs_trip_and_reset_session() -> None:
    breaker = CircuitBreaker()
    now = 1_700_000_000.0
    breaker.record_cache_write("cw-sess", 800, window_seconds=300, now_ts=now)

    # mode="off" leaves cache-write fields at defaults and does not reserve
    _, off_verdict = breaker.evaluate(
        {"messages": [{"role": "user", "content": "hi"}]},
        session_id="cw-sess",
        max_cache_write_tokens_per_window=1000,
        cache_write_window_seconds=300,
        cache_write_enforcement_mode="off",
        estimated_request_cache_write_tokens=300,
        reservation_id="res-off",
        now_ts=now,
    )
    assert off_verdict.triggered is False
    assert off_verdict.cache_write_tier == "normal"
    assert off_verdict.cache_write_inflight_estimate == 0
    assert breaker.get_cache_write_status("cw-sess", 1000, 300, now_ts=now)[1] == 0

    # mode="warn" sets tier="exceeded" and reserves, without tripping
    _, warn_verdict = breaker.evaluate(
        {"messages": [{"role": "user", "content": "hi"}]},
        session_id="cw-sess",
        max_cache_write_tokens_per_window=1000,
        cache_write_window_seconds=300,
        cache_write_enforcement_mode="warn",
        estimated_request_cache_write_tokens=300,
        reservation_id="res-warn",
        now_ts=now,
    )
    assert warn_verdict.triggered is False
    assert warn_verdict.action == "allow"
    assert warn_verdict.cache_write_tokens_window == 800
    assert warn_verdict.cache_write_inflight_estimate == 300
    assert warn_verdict.cache_write_tier == "exceeded"
    assert warn_verdict.cache_write_pct == pytest.approx(110.0)

    # Releasing inflight reservation restores inflight estimate to 0
    breaker.release_inflight_cache_write("cw-sess", "res-warn")
    assert breaker.get_cache_write_status("cw-sess", 1000, 300, now_ts=now)[1] == 0

    # mode="trip" below cap reserves atomically
    _, ok_verdict = breaker.evaluate(
        {"messages": [{"role": "user", "content": "hi"}]},
        session_id="cw-sess",
        max_cache_write_tokens_per_window=1000,
        cache_write_window_seconds=300,
        cache_write_enforcement_mode="trip",
        estimated_request_cache_write_tokens=150,
        reservation_id="res-ok",
        now_ts=now,
    )
    assert ok_verdict.triggered is False
    assert ok_verdict.cache_write_tier == "warning"
    assert ok_verdict.cache_write_inflight_estimate == 150
    assert ok_verdict.cache_write_pct == pytest.approx(95.0)

    # mode="trip" at/above cap rejects WITHOUT reserving
    _, trip_verdict = breaker.evaluate(
        {"messages": [{"role": "user", "content": "hi"}]},
        session_id="cw-sess",
        max_cache_write_tokens_per_window=1000,
        cache_write_window_seconds=300,
        cache_write_enforcement_mode="trip",
        estimated_request_cache_write_tokens=100,
        reservation_id="res-denied",
        now_ts=now,
    )
    assert trip_verdict.triggered is True
    assert trip_verdict.action == "trip"
    assert trip_verdict.cache_write_tokens_window == 800
    assert trip_verdict.cache_write_inflight_estimate == 150
    assert trip_verdict.cache_write_tier == "exceeded"
    assert trip_verdict.cache_write_pct == pytest.approx(105.0)
    # Denied reservation must not be recorded
    assert "res-denied" not in breaker._inflight_cache_writes.get("cw-sess", {})

    # reset_session cleans up all cache-write state
    breaker.reset_session("cw-sess")
    measured, inflight, tier, pct = breaker.get_cache_write_status("cw-sess", 1000, 300, now_ts=now)
    assert (measured, inflight, tier, pct) == (0, 0, "normal", 0.0)


def test_cache_write_loop_trip_does_not_leak_reservation() -> None:
    breaker = CircuitBreaker()
    now = 1_700_000_000.0
    payload = _failing_turn_payload()
    for idx in range(2):
        _, ver = breaker.evaluate(
            payload,
            session_id="loop-cw",
            action="trip",
            repeat_threshold=3,
            max_cache_write_tokens_per_window=10_000,
            cache_write_enforcement_mode="trip",
            estimated_request_cache_write_tokens=1_000,
            reservation_id=f"turn-{idx}",
            now_ts=now,
        )
        assert ver.triggered is False
        breaker.release_inflight_cache_write("loop-cw", f"turn-{idx}")

    _, tripped = breaker.evaluate(
        payload,
        session_id="loop-cw",
        action="trip",
        repeat_threshold=3,
        max_cache_write_tokens_per_window=10_000,
        cache_write_enforcement_mode="trip",
        estimated_request_cache_write_tokens=1_000,
        reservation_id="turn-2",
        now_ts=now,
    )
    assert tripped.triggered is True
    assert tripped.action == "trip"
    assert breaker.get_cache_write_status("loop-cw", 10_000, 300, now_ts=now)[1] == 0


def test_cache_write_restart_hydration_from_ledger(tmp_path) -> None:
    ledger = TelemetryLedger(tmp_path / "telemetry.db")
    now_dt = datetime.now(timezone.utc)

    # Recent non-demo grouped by budget_session when set, otherwise session_id
    ledger.record_request(
        {
            "created_at": (now_dt - timedelta(seconds=120)).isoformat(),
            "session_id": "sub-1",
            "budget_session": "acct-alpha",
            "cache_creation_tokens": 3000,
            "is_demo": False,
        }
    )
    ledger.record_request(
        {
            "created_at": (now_dt - timedelta(seconds=30)).isoformat(),
            "session_id": "sub-2",
            "budget_session": "acct-alpha",
            "cache_creation_tokens": 5000,
            "is_demo": False,
        }
    )
    ledger.record_request(
        {
            "created_at": (now_dt - timedelta(seconds=45)).isoformat(),
            "session_id": "solo-sess",
            "budget_session": None,
            "cache_creation_tokens": 1500,
            "is_demo": False,
        }
    )
    # Excluded: demo, zero tokens, expired outside 300s window
    ledger.record_request(
        {
            "created_at": (now_dt - timedelta(seconds=10)).isoformat(),
            "session_id": "demo-sess",
            "cache_creation_tokens": 99_000,
            "is_demo": True,
        }
    )
    ledger.record_request(
        {
            "created_at": (now_dt - timedelta(seconds=10)).isoformat(),
            "session_id": "zero-sess",
            "cache_creation_tokens": 0,
            "is_demo": False,
        }
    )
    ledger.record_request(
        {
            "created_at": (now_dt - timedelta(seconds=600)).isoformat(),
            "session_id": "acct-alpha",
            "budget_session": "acct-alpha",
            "cache_creation_tokens": 50_000,
            "is_demo": False,
        }
    )

    events = ledger.recent_cache_write_events(window_seconds=300)
    assert set(events.keys()) == {"acct-alpha", "solo-sess"}
    assert [tok for _, tok in events["acct-alpha"]] == [3000, 5000]
    assert events["acct-alpha"][0][0] <= events["acct-alpha"][1][0]
    assert [tok for _, tok in events["solo-sess"]] == [1500]

    fresh_breaker = CircuitBreaker()
    fresh_breaker.hydrate_cache_writes(events, window_seconds=300)
    measured, inflight, tier, pct = fresh_breaker.get_cache_write_status(
        "acct-alpha", max_tokens=10_000, window_seconds=300
    )
    assert measured == 8000
    assert inflight == 0
    assert tier == "elevated"
    assert pct == pytest.approx(80.0)


def test_cache_write_multithread_race_atomic_reservation() -> None:
    breaker = CircuitBreaker()
    num_threads = 16
    barrier = threading.Barrier(num_threads)
    now = time.time()
    verdicts: list[BreakerVerdict] = []
    verdicts_lock = threading.Lock()

    def worker(idx: int) -> None:
        barrier.wait()
        _, verdict = breaker.evaluate(
            {"messages": [{"role": "user", "content": f"req {idx}"}]},
            session_id="race-sess",
            max_cache_write_tokens_per_window=10_000,
            cache_write_window_seconds=300,
            cache_write_enforcement_mode="trip",
            estimated_request_cache_write_tokens=3_000,
            reservation_id=f"req-{idx}",
            now_ts=now,
        )
        with verdicts_lock:
            verdicts.append(verdict)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    allowed = [v for v in verdicts if not v.triggered]
    tripped = [v for v in verdicts if v.triggered and v.action == "trip"]
    assert len(allowed) == 3
    assert len(tripped) == 13

    measured, inflight, tier, pct = breaker.get_cache_write_status(
        "race-sess", max_tokens=10_000, window_seconds=300, now_ts=now
    )
    assert measured == 0
    assert inflight == 9_000
    assert tier == "warning"
    assert pct == pytest.approx(90.0)

    for i in range(num_threads):
        breaker.release_inflight_cache_write("race-sess", f"req-{i}")
    assert breaker.get_cache_write_status("race-sess", 10_000, 300, now_ts=now)[1] == 0


def test_recent_cache_write_events_limit_keeps_newest_ascending(tmp_path) -> None:
    ledger = TelemetryLedger(tmp_path / "newest.db")
    now_dt = datetime.now(timezone.utc)

    for idx, tokens in enumerate((100, 200, 300, 400, 500)):
        ledger.record_request(
            {
                "created_at": (now_dt - timedelta(seconds=200 - idx * 20)).isoformat(),
                "session_id": "sess-newest",
                "cache_creation_tokens": tokens,
                "is_demo": False,
            }
        )

    events = ledger.recent_cache_write_events(window_seconds=300, limit=3)
    assert list(events.keys()) == ["sess-newest"]
    got = events["sess-newest"]
    assert [tok for _, tok in got] == [300, 400, 500]
    assert got[0][0] < got[1][0] < got[2][0]


def test_seat_repo_attribution_include_demo_flag(tmp_path) -> None:
    ledger = TelemetryLedger(tmp_path / "attr.db")
    ledger.record_request(
        {
            "session_id": "live-1",
            "seat_id": "alice",
            "repo": "org/live",
            "actual_cost_usd": 1.25,
            "is_demo": False,
        }
    )
    ledger.record_request(
        {
            "session_id": "demo-1",
            "seat_id": "demo-bot",
            "repo": "org/demo",
            "actual_cost_usd": 9.99,
            "is_demo": True,
        }
    )
    ledger.record_incident("demo-1", "loop_pivoted", "medium", "demo", is_demo=True, seat_id="demo-bot", repo="org/demo")
    ledger.record_sentinel_finding(
        {"session_id": "demo-1", "seat_id": "demo-bot", "repo": "org/demo", "kind": "alert", "is_demo": True}
    )

    with_demo = ledger.seat_repo_attribution(days=30)
    assert {r["seat_id"] for r in with_demo["by_seat"]} == {"alice", "demo-bot"}
    assert {r["repo"] for r in with_demo["by_repo"]} == {"org/live", "org/demo"}

    live_only = ledger.seat_repo_attribution(days=30, include_demo=False)
    assert [r["seat_id"] for r in live_only["by_seat"]] == ["alice"]
    assert [r["repo"] for r in live_only["by_repo"]] == ["org/live"]
