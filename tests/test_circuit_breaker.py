"""Tests for CircuitBreaker semantic loop detection, pivot injection, and USD budget trip."""

from __future__ import annotations

from cachesurgeon.engine.circuit_breaker import CircuitBreaker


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
