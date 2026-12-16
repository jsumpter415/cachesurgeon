"""Regression tests for model pricing lookup, cost estimation, and cascade routing."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from cachesurgeon.config import (
    DEFAULT_CLOUD_PRICE,
    LOCAL_FREE_PRICE,
    MODEL_PRICING,
    CacheSurgeonSettings,
    GuardrailPolicy,
    ModelPrice,
    estimate_costs,
    lookup_model_price,
)
from cachesurgeon.engine.cascade_router import CascadeRouter, same_family_fallback
from cachesurgeon.proxy.server import create_app


@pytest.mark.parametrize("model_name,expected", list(MODEL_PRICING.items()))
def test_every_declared_model_resolves_to_its_own_price(model_name: str, expected) -> None:
    assert lookup_model_price(model_name) == expected
    assert lookup_model_price(f"  {model_name.upper()}  ") == expected


@pytest.mark.parametrize(
    "alias,expected_key",
    [
        ("gpt-4.1-mini-2025-04-14", "gpt-4.1-mini"),
        ("gpt-4o-mini-2024-07-18", "gpt-4o-mini"),
        ("gpt-4.1-2025-04-14", "gpt-4.1"),
        ("gpt-4o-2024-08-06", "gpt-4o"),
        ("gpt-5-mini-2026-01-15", "gpt-5-mini"),
        ("gpt-5-nano-2026-01-15", "gpt-5-nano"),
        ("gpt-6-luna-2026-09-22", "gpt-6-luna"),
        ("gpt-6.2-sol-2026-11-17", "gpt-6.2-sol"),
        ("gpt-6.3-astra-2026-12-01", "gpt-6.3-astra"),
        ("claude-sonnet-5-5-20260601", "claude-sonnet-5-5"),
        ("claude-haiku-5-5-20261007", "claude-haiku-5-5"),
        ("claude-opus-4-8-20260501", "claude-opus-4-8"),
        ("claude-sonnet-4-20250514", "claude-sonnet-4"),
    ],
)
def test_versioned_aliases_match_longest_delimiter_bounded_prefix(
    alias: str, expected_key: str
) -> None:
    assert lookup_model_price(alias) == MODEL_PRICING[expected_key]


@pytest.mark.parametrize(
    "local_model",
    [
        "ollama:gpt-4.1-mini",
        "local:gpt-6-luna",
        "gemma4:e4b",
        "qwen2.5-coder:32b",
    ],
)
def test_local_models_remain_free(local_model: str) -> None:
    assert lookup_model_price(local_model) == LOCAL_FREE_PRICE


@pytest.mark.parametrize("unknown_model", ["", "unknown-cloud-model", "gpt-4.1extra"])
def test_unknown_or_non_delimited_models_use_default_cloud_price(unknown_model: str) -> None:
    assert lookup_model_price(unknown_model) == DEFAULT_CLOUD_PRICE


def test_estimate_costs_mini_models_and_cascade_savings() -> None:
    # 1M uncached input tokens on gpt-4.1-mini -> $0.40 (not $2.00)
    raw, actual, saved = estimate_costs(
        model="gpt-4.1-mini",
        prompt_tokens=1_000_000,
        cached_tokens=0,
        completion_tokens=0,
    )
    assert raw == 0.40
    assert actual == 0.40
    assert saved == 0.0

    # 1M uncached input tokens on gpt-4o-mini -> $0.15 (not $2.50)
    raw_4o, actual_4o, _ = estimate_costs(
        model="gpt-4o-mini",
        prompt_tokens=1_000_000,
        cached_tokens=0,
        completion_tokens=0,
    )
    assert raw_4o == 0.15
    assert actual_4o == 0.15

    # Cascading from gpt-4.1 -> gpt-4.1-mini records real savings ($2.00 -> $0.40 = $1.60 saved)
    raw_c, actual_c, saved_c = estimate_costs(
        model="gpt-4.1-mini",
        original_model="gpt-4.1",
        prompt_tokens=1_000_000,
        cached_tokens=0,
        completion_tokens=0,
    )
    assert raw_c == 2.00
    assert actual_c == 0.40
    assert saved_c == 1.60

    # Cascading from gpt-6.2-sol -> gpt-6-luna records real savings ($2.00 -> $0.10 = $1.90 saved)
    raw_g6, actual_g6, saved_g6 = estimate_costs(
        model="gpt-6-luna",
        original_model="gpt-6.2-sol",
        prompt_tokens=1_000_000,
        cached_tokens=0,
        completion_tokens=0,
    )
    assert raw_g6 == 2.00
    assert actual_g6 == 0.10
    assert saved_g6 == 1.90


def test_same_family_fallback_active_ladders_and_no_self_loops() -> None:
    assert same_family_fallback("gpt-6.3-astra") == "gpt-6.2-sol"
    assert same_family_fallback("gpt-6.3-astra-2026-12-01") == "gpt-6.2-sol"
    assert same_family_fallback("gpt-6.2-astra") == "gpt-6.2-sol"
    assert same_family_fallback("gpt-6.2-sol-2026-11-17") == "gpt-6.1-terra"
    assert same_family_fallback("gpt-6.1-terra") == "gpt-6-luna"
    assert same_family_fallback("gpt-5") == "gpt-5-mini"
    assert same_family_fallback("claude-opus-5-5") == "claude-sonnet-5-5"
    assert same_family_fallback("claude-sonnet-5-5-20260601") == "claude-haiku-5-5"
    assert same_family_fallback("claude-opus-4-8") == "claude-sonnet-4-6"

    # Terminal / already-cheap models must not self-loop or upgrade to a pricier sibling
    assert same_family_fallback("gpt-4.1-mini") is None
    assert same_family_fallback("gpt-4.1-mini-2025-04-14") is None
    assert same_family_fallback("gpt-4o-mini") is None
    assert same_family_fallback("gpt-5-mini") is None
    assert same_family_fallback("gpt-5-nano") is None
    assert same_family_fallback("gpt-6-luna") is None
    assert same_family_fallback("claude-haiku-5-5") is None


def test_default_cheap_cascade_model_is_active_gpt_6_luna() -> None:
    policy = GuardrailPolicy()
    assert policy.cheap_cascade_model == "gpt-6-luna"
    decision = CascadeRouter().decide(
        payload={
            "model": "gpt-6.2-sol",
            "messages": [{"role": "user", "content": "Fix typo in this docstring"}],
        },
        incoming_provider="openai",
        cascade_mode="auto",
    )
    assert decision.target_model == "gpt-6-luna"
    assert decision.cascaded is True


def test_proxy_json_and_sse_accounting_use_exact_mini_and_luna_prices(tmp_path: Path) -> None:
    async def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body.get("stream"):
            sse = (
                'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"ok"}}]}\n\n'
                'data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],'
                '"usage":{"prompt_tokens":1000000,"completion_tokens":0,"prompt_tokens_details":{"cached_tokens":0}}}\n\n'
                "data: [DONE]\n\n"
            )
            return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-2",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {
                    "prompt_tokens": 1_000_000,
                    "completion_tokens": 0,
                    "prompt_tokens_details": {"cached_tokens": 0},
                },
            },
        )

    settings = CacheSurgeonSettings(data_dir=tmp_path / "data")
    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        # JSON path: gpt-4.1-mini -> $0.40
        r_json = client.post(
            "/v1/chat/completions",
            headers={"X-CacheSurgeon-Session": "sess-json"},
            json={"model": "gpt-4.1-mini", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_json.status_code == 200
        assert app.state.runtime.breaker.get_spend("sess-json") == pytest.approx(0.40, abs=1e-6)

        # SSE path: gpt-4o-mini -> $0.15
        r_sse = client.post(
            "/v1/chat/completions",
            headers={"X-CacheSurgeon-Session": "sess-sse"},
            json={"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_sse.status_code == 200
        assert app.state.runtime.breaker.get_spend("sess-sse") == pytest.approx(0.15, abs=1e-6)

        # JSON path: gpt-6-luna -> $0.10
        r_luna = client.post(
            "/v1/chat/completions",
            headers={"X-CacheSurgeon-Session": "sess-luna"},
            json={"model": "gpt-6-luna", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_luna.status_code == 200
        assert app.state.runtime.breaker.get_spend("sess-luna") == pytest.approx(0.10, abs=1e-6)


def test_gpt_6_3_astra_pricing_and_cascade_savings() -> None:
    assert MODEL_PRICING["gpt-6.3-astra"] == ModelPrice(8.00, 0.40, 40.00)
    raw, actual, saved = estimate_costs(
        model="gpt-6.2-sol",
        original_model="gpt-6.3-astra",
        prompt_tokens=1_000_000,
        cached_tokens=0,
        completion_tokens=0,
    )
    assert raw == 8.00
    assert actual == 2.00
    assert saved == 6.00

    raw_c, actual_c, saved_c = estimate_costs(
        model="gpt-6.2-sol",
        original_model="gpt-6.3-astra",
        prompt_tokens=1_000_000,
        cached_tokens=1_000_000,
        assumed_unhealed_cached_tokens=1_000_000,
        completion_tokens=0,
    )
    assert raw_c == 0.40
    assert actual_c == 0.10
    assert saved_c == 0.30


def test_guardrail_policy_v034_defaults_and_validation() -> None:
    p1 = GuardrailPolicy()
    p2 = GuardrailPolicy()
    assert p1.failover_on_overload is True
    assert p1.tool_result_compaction_mode == "audit"
    assert p1.tool_result_max_chars == 16_000
    assert p1.tool_result_injection_mode == "audit"
    assert p1.max_cache_write_tokens_per_window == 2_000_000
    assert p1.cache_write_window_seconds == 300
    assert p1.cache_write_enforcement_mode == "warn"
    assert p1.schema_pruning_mode == "off"
    assert p1.tool_allowlist == []
    assert p1.tool_denylist == []
    assert p1.tool_allowlist is not p2.tool_allowlist
    assert p1.tool_denylist is not p2.tool_denylist

    custom = GuardrailPolicy(
        failover_on_overload=False,
        tool_result_compaction_mode="compact",
        tool_result_max_chars=500,
        tool_result_injection_mode="sanitize",
        max_cache_write_tokens_per_window=10_000,
        cache_write_window_seconds=30,
        cache_write_enforcement_mode="trip",
        schema_pruning_mode="allowlist",
        tool_allowlist=["read_file"],
        tool_denylist=["bash"],
    )
    assert custom.tool_result_compaction_mode == "compact"
    assert custom.cache_write_enforcement_mode == "trip"
    assert custom.schema_pruning_mode == "allowlist"

    for bad_kwargs in (
        {"tool_result_compaction_mode": "invalid"},
        {"tool_result_max_chars": 499},
        {"tool_result_max_chars": 500_001},
        {"tool_result_injection_mode": "block"},
        {"max_cache_write_tokens_per_window": 9_999},
        {"max_cache_write_tokens_per_window": 500_000_001},
        {"cache_write_window_seconds": 29},
        {"cache_write_window_seconds": 86_401},
        {"cache_write_enforcement_mode": "block"},
        {"schema_pruning_mode": "strict"},
    ):
        with pytest.raises(ValidationError):
            GuardrailPolicy(**bad_kwargs)
