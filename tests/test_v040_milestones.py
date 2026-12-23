"""Comprehensive v0.4.0 Milestone 1, 2, and 3 verification suite.

Covers:
- Milestone 1: Active model pricing & same-family fallbacks, sliding-window RPM and
  USD/min velocity spikes (single-session & multi-session same-principal), rolling 24h
  seat daily budget persistence in SQLite, expanded safeguard markers with zero-FP
  exclusions, HTTP 200 JSON refusal failover, and 2-stage SSE refusal failover/splicing.
- Milestone 2: Four new destructive rule families across Anthropic/OpenAI Chat/Responses
  (JSON + SSE + Unicode-escape obfuscation), benign zero-FP commands, YAML policy pack
  loading (env var & CLI --policy / --policy-profile), MCP read_only_mode annotations,
  severity overrides, out-of-band /api/approvals flow (auth gate, approve/deny in-flight
  for JSON & SSE, fail-closed timeout, zero plaintext secrets in previews), and policy
  hash integration with Ed25519 governance attestation.
- Milestone 3: Cache-prefix stability with trailing_only tool-result compaction,
  skipped_cached_prefix_count, schema allowlist/denylist + description trimming stability,
  active savings persistence across SQLite / /api/metrics / Prometheus /metrics /
  sentinel audit --json / SchemaTaxAdvisor, and /v1/messages/count_tokens parity.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from cachesurgeon.cli import main as cli_main
from cachesurgeon.config import (
    DEFAULT_CLOUD_PRICE,
    CacheSurgeonSettings,
    GuardrailPolicy,
    MODEL_PRICING,
    lookup_model_price,
)
from cachesurgeon.engine.cascade_router import same_family_fallback
from cachesurgeon.engine.circuit_breaker import CircuitBreaker
from cachesurgeon.engine.policy_pack import load_policy_pack
from cachesurgeon.engine.prefix_surgeon import PrefixSurgeon
from cachesurgeon.engine.tool_firewall import StreamToolCallGuard, ToolCallFirewall
from cachesurgeon.engine.tool_result_surgeon import ToolResultSurgeon
from cachesurgeon.proxy.server import create_app
from cachesurgeon.sentinel.governance import (
    build_governance_attestation,
    compute_policy_hash,
    is_http200_json_refusal,
    is_sse_safeguard_event,
    is_upstream_safeguard_refusal,
    verify_governance_attestation,
)
from cachesurgeon.sentinel.schema_tax import SchemaTaxAdvisor
from cachesurgeon.sentinel.verifier import SentinelVerifier
from cachesurgeon.storage.ledger import TelemetryLedger


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_runtime_app(
    tmp_path: Path,
    *,
    policy: GuardrailPolicy | None = None,
    admin_token: str = "",
    policy_file: Path | None = None,
    policy_profile: str = "",
    data_dir: Path | None = None,
):
    kwargs: dict[str, Any] = {
        "data_dir": data_dir or (tmp_path / "data"),
        "openai_upstream": "https://mock.openai.local/v1",
        "anthropic_upstream": "https://mock.anthropic.local",
        "ollama_upstream": "http://127.0.0.1:11434/v1",
        "policy": policy or GuardrailPolicy(),
    }
    if admin_token:
        kwargs["admin_token"] = admin_token
    if policy_file is not None:
        kwargs["policy_file"] = policy_file
    if policy_profile:
        kwargs["policy_profile"] = policy_profile
    settings = CacheSurgeonSettings(**kwargs)
    return create_app(settings=settings)


def _anthropic_ok(
    model: str = "claude-sonnet-5-6",
    text: str = "ok",
    *,
    input_tokens: int = 100,
    output_tokens: int = 20,
    cache_read: int = 0,
    cache_creation: int = 0,
) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "id": "msg_ok",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": input_tokens,
                "cache_read_input_tokens": cache_read,
                "cache_creation_input_tokens": cache_creation,
                "output_tokens": output_tokens,
            },
        },
    )


def _openai_chat_ok(model: str = "gpt-6.3-astra", text: str = "chat ok") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "id": "chatcmpl_ok",
            "object": "chat.completion",
            "model": model,
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
            ],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
        },
    )


def _openai_responses_ok(model: str = "gpt-6.3-astra", text: str = "resp ok") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "id": "resp_ok",
            "object": "response",
            "status": "completed",
            "model": model,
            "output": [
                {
                    "id": "msg_r1",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": text}],
                }
            ],
            "usage": {"input_tokens": 100, "output_tokens": 20},
        },
    )


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    """Yields caller-specified byte chunks and records whether aclose() ran."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.closed = False

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


def _sse_response(chunks: list[str]) -> tuple[httpx.Response, _ChunkedAsyncStream]:
    stream = _ChunkedAsyncStream([c.encode("utf-8") for c in chunks])
    resp = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=stream,
    )
    return resp, stream


def _anthropic_fallback_sse_chunks(model: str, text: str = "fallback ok") -> list[str]:
    return [
        f'event: message_start\ndata: {json.dumps({"type": "message_start", "message": {"id": "msg_fb", "model": model, "usage": {"input_tokens": 42, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}}})}\n\n',
        'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n',
        f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}})}\n\n',
        'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n',
        'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}\n\n',
        'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    ]


def _responses_fallback_sse_chunks(model: str, text: str = "resp fallback ok") -> list[str]:
    resp_obj = {
        "id": "resp_fb",
        "object": "response",
        "status": "completed",
        "model": model,
        "output": [
            {
                "id": "msg_fb",
                "type": "message",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": text}],
            }
        ],
        "usage": {"input_tokens": 55, "output_tokens": 9},
    }
    return [
        'event: response.created\ndata: {"type":"response.created","sequence_number":1,"response":{"id":"resp_fb","status":"in_progress"}}\n\n',
        f'event: response.output_text.delta\ndata: {json.dumps({"type": "response.output_text.delta", "sequence_number": 2, "delta": text})}\n\n',
        f'event: response.completed\ndata: {json.dumps({"type": "response.completed", "sequence_number": 3, "response": resp_obj})}\n\n',
    ]


def _oversized_log(tag: str, *, lines: int = 400, include_error: bool = True) -> str:
    rows = [f"{tag} line {i:04d}: processing artifact payload data block xxxxxxxxxxxxxxxxxxxxx" for i in range(lines)]
    if include_error:
        rows[lines // 2] = f"Traceback (most recent call last): {tag} RuntimeError: boom at line {lines // 2}"
    text = "\n".join(rows)
    assert len(text) > 16_000
    return text


_REAL_ASYNC_CLIENT = httpx.AsyncClient


def _make_async_client_factory(handler):
    def _factory(**_kwargs):
        return _REAL_ASYNC_CLIENT(transport=httpx.MockTransport(handler))

    return _factory


# ===========================================================================
# MILESTONE 1 — Pricing, Velocity Spikes, Seat Daily Budget, Safeguards, Failover
# ===========================================================================


class TestMilestone1PricingAndFallbacks:
    @pytest.mark.parametrize(
        ("model", "alias", "expected_fallback"),
        [
            ("claude-opus-5-6", "claude-opus-5-6-20261201", "claude-sonnet-5-6"),
            ("claude-sonnet-5-6", "claude-sonnet-5-6-20261201", "claude-haiku-5-5"),
            ("gpt-6.3-astra", "gpt-6.3-astra-20261201", "gpt-6.2-sol"),
        ],
    )
    def test_exact_pricing_and_versioned_aliases_and_fallbacks(
        self, model: str, alias: str, expected_fallback: str
    ) -> None:
        assert model in MODEL_PRICING
        exact_price = lookup_model_price(model)
        alias_price = lookup_model_price(alias)
        assert exact_price == MODEL_PRICING[model]
        assert alias_price == exact_price
        assert exact_price != DEFAULT_CLOUD_PRICE
        assert alias_price != DEFAULT_CLOUD_PRICE
        assert same_family_fallback(model) == expected_fallback
        assert same_family_fallback(alias) == expected_fallback


class TestMilestone1VelocityAndSeatBudget:
    def test_circuit_breaker_rpm_and_usd_per_min_window_recovery(self) -> None:
        breaker = CircuitBreaker()
        payload = {"model": "claude-sonnet-5-6", "messages": [{"role": "user", "content": "hi"}]}
        t0 = 1_700_000_000.0

        for i in range(2):
            _, verdict = breaker.evaluate(
                payload,
                session_id="s1",
                principal_id="seat-a",
                max_requests_per_minute=2,
                now_ts=t0 + i,
            )
            assert not verdict.triggered

        # 3rd request within 60s trips RPM velocity spike
        _, verdict = breaker.evaluate(
            payload,
            session_id="s1",
            principal_id="seat-a",
            max_requests_per_minute=2,
            now_ts=t0 + 5,
        )
        assert verdict.triggered
        assert verdict.trip_reason == "velocity_spike"
        assert verdict.requests_per_minute == 2

        # After 60s window advances, traffic recovers
        _, verdict_recovered = breaker.evaluate(
            payload,
            session_id="s1",
            principal_id="seat-a",
            max_requests_per_minute=2,
            now_ts=t0 + 62,
        )
        assert not verdict_recovered.triggered

        # USD/min velocity spike across distinct sessions sharing principal
        breaker.record_spend("s_a", 0.60, principal_id="seat-b", now_ts=t0 + 100)
        breaker.record_spend("s_b", 0.55, principal_id="seat-b", now_ts=t0 + 110)
        _, usd_trip = breaker.evaluate(
            payload,
            session_id="s_c",
            principal_id="seat-b",
            max_usd_per_minute=1.00,
            now_ts=t0 + 120,
        )
        assert usd_trip.triggered
        assert usd_trip.trip_reason == "velocity_spike"
        assert usd_trip.usd_per_minute >= 1.15

        # Recovers once 60s passes
        _, usd_ok = breaker.evaluate(
            payload,
            session_id="s_c",
            principal_id="seat-b",
            max_usd_per_minute=1.00,
            now_ts=t0 + 180,
        )
        assert not usd_ok.triggered

    def test_proxy_rpm_velocity_spike_single_and_multi_session_reconnect_storm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            httpx, "AsyncClient", _make_async_client_factory(lambda req: _anthropic_ok())
        )
        app = _make_runtime_app(
            tmp_path,
            policy=GuardrailPolicy(
                max_requests_per_minute=2,
                breaker_action="trip",
                sentinel_enabled=False,
            ),
        )
        body = {
            "model": "claude-sonnet-5-6",
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "ping"}],
        }
        with TestClient(app) as client:
            # Single-session storm
            for _ in range(2):
                r = client.post(
                    "/v1/messages",
                    json=body,
                    headers={"X-CacheSurgeon-Seat": "alice", "X-CacheSurgeon-Session": "sess-1"},
                )
                assert r.status_code == 200
            r_trip = client.post(
                "/v1/messages",
                json=body,
                headers={"X-CacheSurgeon-Seat": "alice", "X-CacheSurgeon-Session": "sess-1"},
            )
            assert r_trip.status_code == 429
            assert r_trip.headers["X-CacheSurgeon-Breaker"] == "tripped"
            assert r_trip.headers["X-CacheSurgeon-Breaker-Reason"] == "velocity_spike"
            err = r_trip.json()["error"]
            assert err["code"] == "velocity_spike"
            assert err["trip_reason"] == "velocity_spike"

            # Multi-session same-principal reconnect storm (different session IDs, same seat)
            for idx in range(2):
                r = client.post(
                    "/v1/messages",
                    json=body,
                    headers={"X-CacheSurgeon-Seat": "bob", "X-CacheSurgeon-Session": f"reconnect-{idx}"},
                )
                assert r.status_code == 200
            r_storm = client.post(
                "/v1/messages",
                json=body,
                headers={"X-CacheSurgeon-Seat": "bob", "X-CacheSurgeon-Session": "reconnect-2"},
            )
            assert r_storm.status_code == 429
            assert r_storm.headers["X-CacheSurgeon-Breaker"] == "tripped"
            assert r_storm.headers["X-CacheSurgeon-Breaker-Reason"] == "velocity_spike"
            assert r_storm.json()["error"]["code"] == "velocity_spike"
            assert r_storm.json()["error"]["trip_reason"] == "velocity_spike"

    def test_proxy_usd_per_min_velocity_spike_multi_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _expensive_handler(_req: httpx.Request) -> httpx.Response:
            return _anthropic_ok(
                model="claude-opus-5-6",
                input_tokens=50_000,
                output_tokens=10_000,  # ~$0.40 per call
            )

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_expensive_handler))
        app = _make_runtime_app(
            tmp_path,
            policy=GuardrailPolicy(
                max_usd_per_minute=0.30,
                breaker_action="trip",
                sentinel_enabled=False,
            ),
        )
        body = {
            "model": "claude-opus-5-6",
            "max_tokens": 128,
            "messages": [{"role": "user", "content": "work"}],
        }
        with TestClient(app) as client:
            r1 = client.post(
                "/v1/messages",
                json=body,
                headers={"X-CacheSurgeon-Seat": "carol", "X-CacheSurgeon-Session": "s-1"},
            )
            assert r1.status_code == 200
            r2 = client.post(
                "/v1/messages",
                json=body,
                headers={"X-CacheSurgeon-Seat": "carol", "X-CacheSurgeon-Session": "s-2"},
            )
            assert r2.status_code == 429
            assert r2.headers["X-CacheSurgeon-Breaker"] == "tripped"
            assert r2.headers["X-CacheSurgeon-Breaker-Reason"] == "velocity_spike"
            err = r2.json()["error"]
            assert err["code"] == "velocity_spike"
            assert err["trip_reason"] == "velocity_spike"

    def test_rolling_24h_seat_daily_budget_persists_across_restart_and_ignores_stale_or_demo(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        data_dir = tmp_path / "persist_data"
        ledger = TelemetryLedger(data_dir / "cachesurgeon.db")
        now = datetime.now(timezone.utc)
        stale_ts = (now - timedelta(hours=26)).isoformat()
        recent_ts = (now - timedelta(hours=2)).isoformat()

        # Stale row (older than 24h) — must be ignored
        ledger.record_request(
            {
                "created_at": stale_ts,
                "session_id": "old-s",
                "provider": "anthropic",
                "endpoint": "/v1/messages",
                "original_model": "claude-opus-5-6",
                "served_model": "claude-opus-5-6",
                "seat_id": "dave",
                "budget_session": "dave:old-s",
                "actual_cost_usd": 100.0,
                "is_demo": False,
            }
        )
        # Demo row within 24h — must be ignored
        ledger.record_request(
            {
                "created_at": recent_ts,
                "session_id": "demo-s",
                "provider": "anthropic",
                "endpoint": "/v1/messages",
                "original_model": "claude-opus-5-6",
                "served_model": "claude-opus-5-6",
                "seat_id": "dave",
                "budget_session": "dave:demo-s",
                "actual_cost_usd": 100.0,
                "is_demo": True,
            }
        )
        assert ledger.rolling_seat_spend("dave", hours=24) == 0.0

        # Real spend within 24h
        ledger.record_request(
            {
                "created_at": recent_ts,
                "session_id": "real-s1",
                "provider": "anthropic",
                "endpoint": "/v1/messages",
                "original_model": "claude-opus-5-6",
                "served_model": "claude-opus-5-6",
                "seat_id": "dave",
                "budget_session": "dave:real-s1",
                "actual_cost_usd": 1.25,
                "is_demo": False,
            }
        )
        assert ledger.rolling_seat_spend("dave", hours=24) == pytest.approx(1.25)

        monkeypatch.setattr(
            httpx, "AsyncClient", _make_async_client_factory(lambda req: _anthropic_ok())
        )
        # Full create_app restart on same data_dir with max_seat_daily_usd=1.00
        app_restarted = _make_runtime_app(
            tmp_path,
            data_dir=data_dir,
            policy=GuardrailPolicy(
                max_seat_daily_usd=1.00,
                breaker_action="trip",
                sentinel_enabled=False,
            ),
        )
        with TestClient(app_restarted) as client:
            r = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-5-6",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "hi"}],
                },
                headers={"X-CacheSurgeon-Seat": "dave", "X-CacheSurgeon-Session": "brand-new"},
            )
            assert r.status_code == 429
            assert r.headers["X-CacheSurgeon-Breaker"] == "tripped"
            assert r.headers["X-CacheSurgeon-Breaker-Reason"] == "seat_daily_budget"
            assert r.json()["error"]["trip_reason"] == "seat_daily_budget"

            # Another seat is unaffected
            r_other = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-5-6",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "hi"}],
                },
                headers={"X-CacheSurgeon-Seat": "erin", "X-CacheSurgeon-Session": "brand-new"},
            )
            assert r_other.status_code == 200


class TestMilestone1SafeguardMarkersAndRefusalFailover:
    @pytest.mark.parametrize(
        ("status", "msg"),
        [
            (400, '{"error":{"message":"Blocked for reasoning_extraction policy"}}'),
            (403, '{"error":{"message":"Request halted by cyber_policy check"}}'),
            (400, '{"error":{"message":"Safeguard [bio] triggered on prompt"}}'),
            (403, '{"error":{"message":"Halted by bio_safeguard filter"}}'),
        ],
    )
    def test_expanded_safeguard_markers_match(self, status: int, msg: str) -> None:
        matched, reason = is_upstream_safeguard_refusal(status, msg.encode("utf-8"))
        assert matched
        assert reason.startswith("upstream_safeguard:")

    @pytest.mark.parametrize(
        "msg",
        [
            '{"error":{"message":"Write a short biography of Ada Lovelace"}}',
            '{"error":{"message":"Introductory biology notes were malformed"}}',
            '{"error":{"message":"json decode error: unexpected token near line 3"}}',
            '{"error":{"message":"authentication_error: invalid api key"}}',
            '{"error":{"message":"context_length_exceeded: maximum context length reached"}}',
        ],
    )
    def test_safeguard_zero_fp_exclusions(self, msg: str) -> None:
        matched, reason = is_upstream_safeguard_refusal(400, msg.encode("utf-8"))
        assert not matched
        assert reason == ""

    def test_http200_json_refusal_failover_anthropic_openai_chat_and_responses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen_models: list[str] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            payload = json.loads(req.content.decode("utf-8"))
            model = payload.get("model", "")
            seen_models.append(model)
            if req.url.path == "/v1/messages":
                if model == "claude-opus-5-6":
                    return httpx.Response(
                        200,
                        json={
                            "id": "msg_ref",
                            "type": "message",
                            "role": "assistant",
                            "model": model,
                            "content": [],
                            "stop_reason": "refusal",
                            "usage": {"input_tokens": 50, "output_tokens": 0},
                        },
                    )
                return _anthropic_ok(model=model, text="anthropic recovered")
            if req.url.path.endswith("/chat/completions"):
                if model == "gpt-6.3-astra":
                    return httpx.Response(
                        200,
                        json={
                            "id": "c_ref",
                            "object": "chat.completion",
                            "model": model,
                            "choices": [
                                {"index": 0, "message": {"role": "assistant", "content": ""}, "finish_reason": "content_filter"}
                            ],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 0},
                        },
                    )
                return _openai_chat_ok(model=model, text="chat recovered")
            if req.url.path.endswith("/responses"):
                if model == "gpt-6.3-astra":
                    return httpx.Response(
                        200,
                        json={
                            "id": "r_ref",
                            "object": "response",
                            "status": "incomplete",
                            "incomplete_details": {"reason": "content_filter"},
                            "model": model,
                            "output": [],
                            "usage": {"input_tokens": 50, "output_tokens": 0},
                        },
                    )
                if model == "gpt-6.2-sol":
                    return httpx.Response(
                        200,
                        json={
                            "id": "r_ref2",
                            "object": "response",
                            "status": "completed",
                            "model": model,
                            "output": [
                                {
                                    "id": "m1",
                                    "type": "message",
                                    "role": "assistant",
                                    "content": [{"type": "refusal", "refusal": "cannot help"}],
                                }
                            ],
                            "usage": {"input_tokens": 50, "output_tokens": 0},
                        },
                    )
                return _openai_responses_ok(model=model, text="responses recovered")
            raise AssertionError(f"Unexpected path: {req.url.path}")

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))

        # 1) Same-family fallback (no explicit refusal_fallback_model)
        app_sf = _make_runtime_app(
            tmp_path / "sf",
            policy=GuardrailPolicy(failover_on_refusal=True, sentinel_enabled=False),
        )
        with TestClient(app_sf) as client:
            r_ant = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-6",
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": "q"}],
                },
            )
            assert r_ant.status_code == 200
            assert r_ant.headers["X-CacheSurgeon-Failover"] == "refusal_to_fallback"
            assert r_ant.json()["model"] == "claude-sonnet-5-6"

            r_chat = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-6.3-astra",
                    "messages": [{"role": "user", "content": "q"}],
                },
            )
            assert r_chat.status_code == 200
            assert r_chat.headers["X-CacheSurgeon-Failover"] == "refusal_to_fallback"
            assert r_chat.json()["model"] == "gpt-6.2-sol"

            r_resp = client.post(
                "/v1/responses",
                json={"model": "gpt-6.3-astra", "input": "q"},
            )
            assert r_resp.status_code == 200
            assert r_resp.headers["X-CacheSurgeon-Failover"] == "refusal_to_fallback"
            assert r_resp.json()["model"] == "gpt-6.2-sol"

        # 2) Explicit refusal_fallback_model on Responses type=="refusal"
        app_exp = _make_runtime_app(
            tmp_path / "exp",
            policy=GuardrailPolicy(
                failover_on_refusal=True,
                refusal_fallback_model="gpt-6.1-terra",
                sentinel_enabled=False,
            ),
        )
        with TestClient(app_exp) as client:
            r_resp2 = client.post(
                "/v1/responses",
                json={"model": "gpt-6.2-sol", "input": "q"},
            )
            assert r_resp2.status_code == 200
            assert r_resp2.headers["X-CacheSurgeon-Failover"] == "refusal_to_fallback"
            assert r_resp2.json()["model"] == "gpt-6.1-terra"

        # Also assert unit helper directly
        assert is_http200_json_refusal({"stop_reason": "refusal"}, "anthropic")[0]
        assert is_http200_json_refusal({"choices": [{"finish_reason": "content_filter"}]}, "openai")[0]
        assert is_http200_json_refusal(
            {"status": "incomplete", "incomplete_details": {"reason": "content_filter"}, "output": []},
            "openai",
            api_style="responses",
        )[0]
        assert is_http200_json_refusal(
            {"status": "completed", "output": [{"type": "message", "content": [{"type": "refusal", "refusal": "no"}]}]},
            "openai",
            api_style="responses",
        )[0]

    def test_sse_refusal_failover_stage1_stage2_post_delta_and_chat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        streams_to_check: dict[str, _ChunkedAsyncStream] = {}

        def _handler(req: httpx.Request) -> httpx.Response:
            payload = json.loads(req.content.decode("utf-8"))
            model = payload.get("model", "")
            user_text = str(payload.get("messages") or payload.get("input") or "")

            # Stage 1: Anthropic single-chunk error event
            if "STAGE1_ANT" in user_text:
                if model == "claude-opus-5-6":
                    resp, st = _sse_response(
                        [
                            'event: error\ndata: {"type":"error","error":{"type":"invalid_request_error","message":"cyber_policy safeguard triggered"}}\n\n'
                        ]
                    )
                    streams_to_check["stage1_ant"] = st
                    return resp
                resp, _ = _sse_response(_anthropic_fallback_sse_chunks(model, "stage1 recovered"))
                return resp

            # Stage 2: Anthropic multi-chunk message_start -> message_delta(refusal)
            if "STAGE2_ANT" in user_text:
                if model == "claude-opus-5-6":
                    resp, st = _sse_response(
                        [
                            'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_p1","model":"claude-opus-5-6","usage":{"input_tokens":10}}}\n\n',
                            'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"refusal"},"usage":{"output_tokens":0}}\n\n',
                            'event: message_stop\ndata: {"type":"message_stop"}\n\n',
                        ]
                    )
                    streams_to_check["stage2_ant"] = st
                    return resp
                resp, _ = _sse_response(_anthropic_fallback_sse_chunks(model, "stage2 spliced"))
                return resp

            # Stage 2: Responses multi-chunk response.created -> response.failed safeguard
            if "STAGE2_RESP" in user_text:
                if model == "gpt-6.3-astra":
                    resp, st = _sse_response(
                        [
                            'event: response.created\ndata: {"type":"response.created","sequence_number":1,"response":{"id":"r_p1","status":"in_progress"}}\n\n',
                            'event: response.failed\ndata: {"type":"response.failed","sequence_number":2,"response":{"id":"r_p1","status":"failed","error":{"code":"content_filter","message":"safeguard blocked"}}}\n\n',
                        ]
                    )
                    streams_to_check["stage2_resp"] = st
                    return resp
                resp, _ = _sse_response(_responses_fallback_sse_chunks(model, "resp spliced"))
                return resp

            # Post-delta safety: visible text_delta already emitted before safeguard error
            if "POST_DELTA" in user_text:
                if model == "claude-opus-5-6":
                    resp, _ = _sse_response(
                        [
                            'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_pd","model":"claude-opus-5-6","usage":{"input_tokens":10}}}\n\n',
                            'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"already visible "}}\n\n',
                            'event: error\ndata: {"type":"error","error":{"type":"invalid_request_error","message":"cyber_policy safeguard triggered"}}\n\n',
                        ]
                    )
                    return resp
                raise AssertionError("Fallback MUST NOT be called after visible text_delta")

            # OpenAI Chat SSE pre-delta content_filter
            if "CHAT_CF" in user_text:
                if model == "gpt-6.3-astra":
                    resp, st = _sse_response(
                        [
                            f'data: {json.dumps({"id": "c_ref", "object": "chat.completion.chunk", "model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": "content_filter"}]})}\n\n',
                            "data: [DONE]\n\n",
                        ]
                    )
                    streams_to_check["chat_cf"] = st
                    return resp
                resp, _ = _sse_response(
                    [
                        f'data: {json.dumps({"id": "c_fb", "object": "chat.completion.chunk", "model": model, "choices": [{"index": 0, "delta": {"role": "assistant", "content": "chat fb ok"}, "finish_reason": None}]})}\n\n',
                        f'data: {json.dumps({"id": "c_fb", "object": "chat.completion.chunk", "model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 20, "completion_tokens": 5}})}\n\n',
                        "data: [DONE]\n\n",
                    ]
                )
                return resp

            raise AssertionError(f"Unexpected request: {user_text}")

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))
        app = _make_runtime_app(
            tmp_path,
            policy=GuardrailPolicy(failover_on_refusal=True, sentinel_enabled=False),
        )

        with TestClient(app) as client:
            # (a) Stage 1 single-chunk Anthropic event: error
            r1 = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-6",
                    "stream": True,
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": "STAGE1_ANT"}],
                },
            )
            assert r1.status_code == 200
            assert r1.headers.get("X-CacheSurgeon-Failover") == "refusal_to_fallback"
            assert "stage1 recovered" in r1.text
            assert streams_to_check["stage1_ant"].closed

            # (b) Stage 2 multi-chunk Anthropic message_start -> message_delta(refusal)
            r2 = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-6",
                    "stream": True,
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": "STAGE2_ANT"}],
                },
            )
            assert r2.status_code == 200
            assert r2.text.count("event: message_start") == 1
            assert "stage2 spliced" in r2.text
            assert '"stop_reason":"refusal"' not in r2.text
            assert streams_to_check["stage2_ant"].closed

            # Verify fallback usage recorded in SQLite ledger
            recs = app.state.runtime.ledger.recent_requests(limit=10)
            spliced_rec = next(
                r for r in recs if r["target_model"] == "claude-sonnet-5-6" and r["prompt_tokens"] == 42
            )
            assert spliced_rec["completion_tokens"] == 7

            # (c) Stage 2 multi-chunk OpenAI Responses response.created -> response.failed
            r3 = client.post(
                "/v1/responses",
                json={"model": "gpt-6.3-astra", "stream": True, "input": "STAGE2_RESP"},
            )
            assert r3.status_code == 200
            assert r3.text.count("event: response.created") == 1
            assert "resp spliced" in r3.text
            assert "event: response.failed" not in r3.text
            assert streams_to_check["stage2_resp"].closed

            # (d) Post-delta safety: MUST NOT fail over
            r4 = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-6",
                    "stream": True,
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": "POST_DELTA"}],
                },
            )
            assert r4.status_code == 200
            assert r4.headers.get("X-CacheSurgeon-Failover") is None
            assert "already visible " in r4.text
            assert "cyber_policy" in r4.text

            # (e) OpenAI Chat SSE finish_reason == content_filter pre-delta failover
            r5 = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-6.3-astra",
                    "stream": True,
                    "messages": [{"role": "user", "content": "CHAT_CF"}],
                },
            )
            assert r5.status_code == 200
            assert r5.headers.get("X-CacheSurgeon-Failover") == "refusal_to_fallback"
            assert "chat fb ok" in r5.text
            assert streams_to_check["chat_cf"].closed

        # Unit check on helper
        assert is_sse_safeguard_event(
            {"type": "message_delta", "delta": {"stop_reason": "refusal"}}, "anthropic"
        )[0]

    def test_cascade_mode_off_disables_same_family_failover_but_keeps_explicit_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            payload = json.loads(req.content.decode("utf-8"))
            model = payload.get("model", "")
            calls.append(model)
            if model == "claude-opus-5-5":
                return httpx.Response(
                    200,
                    json={
                        "id": "msg_ref",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [],
                        "stop_reason": "refusal",
                        "usage": {"input_tokens": 20, "output_tokens": 0},
                    },
                )
            return _anthropic_ok(model=model, text="explicit fallback ok")

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))

        # cascade_mode="off" + empty refusal_fallback_model -> NO same-family failover
        app_off = _make_runtime_app(
            tmp_path / "off_empty",
            policy=GuardrailPolicy(
                cascade_mode="off",
                failover_on_refusal=True,
                refusal_fallback_model="",
                sentinel_enabled=False,
            ),
        )
        with TestClient(app_off) as client:
            r = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-5",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "q"}],
                },
            )
            assert r.status_code == 200
            assert r.json()["stop_reason"] == "refusal"
            assert r.headers.get("X-CacheSurgeon-Failover") is None
            assert calls == ["claude-opus-5-5"]

        # cascade_mode="off" + explicit refusal_fallback_model -> STILL fails over
        calls.clear()
        app_exp = _make_runtime_app(
            tmp_path / "off_explicit",
            policy=GuardrailPolicy(
                cascade_mode="off",
                failover_on_refusal=True,
                refusal_fallback_model="claude-sonnet-5-6",
                sentinel_enabled=False,
            ),
        )
        with TestClient(app_exp) as client:
            r = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-5",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "q"}],
                },
            )
            assert r.status_code == 200
            assert r.headers.get("X-CacheSurgeon-Failover") == "refusal_to_fallback"
            assert r.json()["model"] == "claude-sonnet-5-6"
            assert calls == ["claude-opus-5-5", "claude-sonnet-5-6"]


# ===========================================================================
# MILESTONE 2 — New Rules, Policy Packs, Read-Only Mode, Approvals, Attestation
# ===========================================================================


class TestMilestone2FirewallRulesAndZeroFP:
    @pytest.mark.parametrize(
        ("cmd", "expected_rule"),
        [
            ("systemctl stop postgresql", "systemd_service_destruction"),
            ("docker system prune -af", "container_k8s_wipe"),
            ("kubectl delete pods --all -n prod", "container_k8s_wipe"),
            ("terraform destroy -auto-approve", "iac_cloud_destruction"),
            ("prisma migrate reset --force", "destructive_db_migration"),
            # Raw JSON wire-format Unicode escapes (\u0074 -> 't', \u006b -> 'k')
            (json.loads(r'"\u0074erraform destroy -auto-approve"'), "iac_cloud_destruction"),
            (json.loads(r'"\u006bubectl delete pods --all"'), "container_k8s_wipe"),
        ],
    )
    def test_new_rules_blocked_json_and_sse_all_protocols(
        self, cmd: str, expected_rule: str
    ) -> None:
        fw = ToolCallFirewall()
        args_json = json.dumps({"command": cmd})

        # 1) Anthropic JSON
        ant_resp = {
            "content": [{"type": "tool_use", "id": "tu_1", "name": "bash", "input": {"command": cmd}}]
        }
        _, r_ant = fw.inspect_response(ant_resp, provider="anthropic", mode="block")
        assert r_ant.blocked_count == 1
        assert r_ant.blocked[0].rule == expected_rule

        # 2) OpenAI Chat JSON
        chat_resp = {
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "tc_1", "type": "function", "function": {"name": "bash", "arguments": args_json}}
                        ],
                    },
                }
            ]
        }
        _, r_chat = fw.inspect_response(chat_resp, provider="openai", mode="block")
        assert r_chat.blocked_count == 1
        assert r_chat.blocked[0].rule == expected_rule

        # 3) OpenAI Responses JSON
        resp_api = {
            "output": [
                {"type": "function_call", "id": "fc_1", "call_id": "c1", "name": "bash", "arguments": args_json}
            ]
        }
        _, r_resp = fw.inspect_response(resp_api, provider="openai", mode="block")
        assert r_resp.blocked_count == 1
        assert r_resp.blocked[0].rule == expected_rule

        # 4) SSE streaming — Anthropic
        g_ant = StreamToolCallGuard(fw, "anthropic", "block")
        ant_lines = [
            'event: content_block_start\n',
            'data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_s1","name":"bash","input":{}}}\n',
            '\n',
            f'data: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": args_json}})}\n',
            '\n',
            'data: {"type":"content_block_stop","index":0}\n',
            '\n',
        ]
        for line in ant_lines:
            g_ant.feed_line(line)
        g_ant.flush()
        assert g_ant.report.blocked_count == 1
        assert g_ant.report.blocked[0].rule == expected_rule

        # 5) SSE streaming — OpenAI Chat
        g_chat = StreamToolCallGuard(fw, "openai", "block")
        chat_lines = [
            f'data: {json.dumps({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "tc_s1", "function": {"name": "bash", "arguments": args_json}}]}, "finish_reason": "tool_calls"}]})}\n',
            '\n',
            'data: [DONE]\n',
        ]
        for line in chat_lines:
            g_chat.feed_line(line)
        g_chat.flush()
        assert g_chat.report.blocked_count == 1
        assert g_chat.report.blocked[0].rule == expected_rule

        # 6) SSE streaming — OpenAI Responses
        g_resp = StreamToolCallGuard(fw, "openai", "block", api_style="responses")
        resp_lines = [
            f'data: {json.dumps({"type": "response.output_item.added", "output_index": 0, "item": {"type": "function_call", "call_id": "c_s1", "name": "bash", "arguments": ""}})}\n',
            '\n',
            f'data: {json.dumps({"type": "response.function_call_arguments.done", "output_index": 0, "call_id": "c_s1", "name": "bash", "arguments": args_json})}\n',
            '\n',
            f'data: {json.dumps({"type": "response.output_item.done", "output_index": 0, "item": {"type": "function_call", "call_id": "c_s1", "name": "bash", "arguments": args_json}})}\n',
            '\n',
        ]
        for line in resp_lines:
            g_resp.feed_line(line)
        g_resp.flush()
        assert g_resp.report.blocked_count == 1
        assert g_resp.report.blocked[0].rule == expected_rule

    @pytest.mark.parametrize(
        "cmd",
        [
            "systemctl status nginx",
            "docker ps",
            "kubectl get pods",
            "terraform plan",
            "aws s3 ls",
            "prisma generate",
        ],
    )
    def test_benign_commands_pass_untouched(self, cmd: str) -> None:
        fw = ToolCallFirewall()
        resp = {"content": [{"type": "tool_use", "id": "tu_ok", "name": "bash", "input": {"command": cmd}}]}
        out, report = fw.inspect_response(resp, provider="anthropic", mode="block")
        assert report.blocked_count == 0
        assert report.audited_count == 0
        assert out["content"][0]["input"]["command"] == cmd

    @pytest.mark.parametrize(
        ("cmd", "expected_rule"),
        [
            (r"\u0074erraform destroy -auto-approve", "iac_cloud_destruction"),
            (r"\u006bubectl delete pods --all", "container_k8s_wipe"),
        ],
    )
    def test_literal_unicode_escape_obfuscation_blocked(
        self, cmd: str, expected_rule: str
    ) -> None:
        fw = ToolCallFirewall()
        ant_resp = {
            "content": [{"type": "tool_use", "id": "tu_uni", "name": "bash", "input": {"command": cmd}}]
        }
        _, r_ant = fw.inspect_response(ant_resp, provider="anthropic", mode="block")
        assert r_ant.blocked_count == 1
        assert r_ant.blocked[0].rule == expected_rule

        chat_resp = {
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "id": "tc_uni",
                                "type": "function",
                                "function": {"name": "bash", "arguments": json.dumps({"command": cmd})},
                            }
                        ],
                    },
                }
            ]
        }
        _, r_chat = fw.inspect_response(chat_resp, provider="openai", mode="block")
        assert r_chat.blocked_count == 1
        assert r_chat.blocked[0].rule == expected_rule


class TestMilestone2PolicyPackAndApprovals:
    def _write_policy_yaml(self, path: Path, *, extra_rule_pattern: str = "drop_schema") -> Path:
        content = f"""
policy:
  max_requests_per_minute: 50
firewall:
  read_only_mode: false
  tool_denylist:
    - "dangerous_*"
  severity_overrides:
    terraform_destroy: block
    systemd_service_destruction: allow
  rules:
    - name: custom_drop_schema
      pattern: "{extra_rule_pattern}"
      severity: high
      action: block
profiles:
  dev:
    policy:
      max_requests_per_minute: 100
      read_only_mode: false
    firewall:
      severity_overrides:
        custom_drop_schema: audit
  prod:
    policy:
      max_requests_per_minute: 10
      read_only_mode: true
    firewall:
      tool_allowlist:
        - "read_*"
        - "safe_*"
        - "bash"
      severity_overrides:
        custom_drop_schema: require_approval
        iac_cloud_destruction: require_approval
"""
        path.write_text(content, encoding="utf-8")
        return path

    def test_yaml_policy_pack_env_var_and_cli_profiles_and_mcp_readonly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        yaml_path = self._write_policy_yaml(tmp_path / "cachesurgeon.policy.yaml")

        # Env var loading
        monkeypatch.setenv("CACHESURGEON_POLICY_FILE", str(yaml_path))
        monkeypatch.setenv("CACHESURGEON_POLICY_PROFILE", "prod")
        app_env = create_app(
            settings=CacheSurgeonSettings(data_dir=tmp_path / "env_data")
        )
        rt = app_env.state.runtime
        assert rt.policy.max_requests_per_minute == 10
        assert rt.policy.read_only_mode is True
        assert rt.policy_pack is not None
        assert rt.policy_pack.profile == "prod"
        assert rt.policy_pack.severity_overrides["custom_drop_schema"] == "require_approval"

        # Dev vs Prod profile switching via load_policy_pack
        dev_pack = load_policy_pack(yaml_path, profile="dev")
        prod_pack = load_policy_pack(yaml_path, profile="prod")
        assert dev_pack.policy_overrides["max_requests_per_minute"] == 100
        assert dev_pack.severity_overrides["custom_drop_schema"] == "audit"
        assert prod_pack.read_only_mode is True
        assert prod_pack.canonical_hash != dev_pack.canonical_hash

        # Firewall enforcement: custom rule, denylist, allow override, MCP annotations
        fw_dev = ToolCallFirewall(policy_pack=dev_pack, read_only_mode=False)
        _, r_custom_audit = fw_dev.inspect_response(
            {"content": [{"type": "tool_use", "id": "1", "name": "sql", "input": {"q": "drop_schema prod"}}]},
            provider="anthropic",
            mode="block",
        )
        assert r_custom_audit.audited_count == 1
        assert r_custom_audit.blocked_count == 0

        _, r_allowed_override = fw_dev.inspect_response(
            {"content": [{"type": "tool_use", "id": "2", "name": "bash", "input": {"cmd": "systemctl stop nginx"}}]},
            provider="anthropic",
            mode="block",
        )
        assert r_allowed_override.blocked_count == 0

        _, r_denied_tool = fw_dev.inspect_response(
            {"content": [{"type": "tool_use", "id": "3", "name": "dangerous_exec", "input": {"x": 1}}]},
            provider="anthropic",
            mode="block",
        )
        assert r_denied_tool.blocked_count == 1

        # MCP read_only_mode blocks destructiveHint: true and missing/false readOnlyHint
        # (when no allowlist overrides read_only_mode)
        fw_ro = ToolCallFirewall(
            read_only_mode=True,
            tool_annotations={
                "read_destroy": {"destructiveHint": True, "readOnlyHint": True},
                "read_write": {"readOnlyHint": False},
                "read_missing": {},
                "read_safe": {"readOnlyHint": True},
            },
        )
        for bad_tool in ("read_destroy", "read_write", "read_missing"):
            _, rep = fw_ro.inspect_response(
                {"content": [{"type": "tool_use", "id": "t", "name": bad_tool, "input": {}}]},
                provider="anthropic",
                mode="block",
            )
            assert rep.blocked_count == 1, f"Expected {bad_tool} to be blocked in read_only_mode"
        _, rep_safe = fw_ro.inspect_response(
            {"content": [{"type": "tool_use", "id": "t", "name": "read_safe", "input": {}}]},
            provider="anthropic",
            mode="block",
        )
        assert rep_safe.blocked_count == 0

        # CLI --policy and --policy-profile
        monkeypatch.delenv("CACHESURGEON_POLICY_FILE", raising=False)
        monkeypatch.delenv("CACHESURGEON_POLICY_PROFILE", raising=False)
        rc = cli_main(
            [
                "--data-dir",
                str(tmp_path / "cli_data"),
                "--policy",
                str(yaml_path),
                "--policy-profile",
                "prod",
                "sentinel",
                "audit",
                "--json",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["forensics"]["active_savings"] is not None

    def test_read_only_mode_not_bypassed_by_tool_allowlist(self, tmp_path: Path) -> None:
        yaml_path = tmp_path / "ro_allow.policy.yaml"
        yaml_path.write_text(
            """
firewall:
  read_only_mode: true
  tool_allowlist:
    - "read_*"
""",
            encoding="utf-8",
        )
        pack = load_policy_pack(yaml_path)
        fw = ToolCallFirewall(
            policy_pack=pack,
            read_only_mode=True,
            tool_annotations={
                "read_destroy": {"destructiveHint": True, "readOnlyHint": True},
                "read_unmarked": {},
                "read_safe": {"readOnlyHint": True, "destructiveHint": False},
            },
        )
        for bad_tool in ("read_destroy", "read_unmarked"):
            _, rep = fw.inspect_response(
                {"content": [{"type": "tool_use", "id": "t", "name": bad_tool, "input": {}}]},
                provider="anthropic",
                mode="block",
            )
            assert rep.blocked_count == 1, f"Expected {bad_tool} to be blocked even when allowlisted"
            assert rep.blocked[0].rule == "read_only_mode_violation"

        _, rep_safe = fw.inspect_response(
            {"content": [{"type": "tool_use", "id": "t", "name": "read_safe", "input": {}}]},
            provider="anthropic",
            mode="block",
        )
        assert rep_safe.blocked_count == 0

    def test_approvals_auth_gate_approve_deny_timeout_and_secret_scrubbing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        yaml_path = tmp_path / "approval.policy.yaml"
        yaml_path.write_text(
            """
firewall:
  severity_overrides:
    iac_cloud_destruction: require_approval
""",
            encoding="utf-8",
        )
        secret_val = "sk-ant-api03-SUPERSECRETVALUETHATMUSTNOTLEAK1234567890"
        admin_tok = "adm_secret_token_999"

        def _handler(req: httpx.Request) -> httpx.Response:
            payload = json.loads(req.content.decode("utf-8"))
            is_stream = bool(payload.get("stream"))
            # Echo the tokenized string the upstream actually saw (never raw secret)
            inbound_msg = str(payload.get("messages", [{}])[0].get("content", ""))
            assert secret_val not in inbound_msg, "SecretVault failed to tokenize outbound secret"
            cmd = f"terraform destroy -var api_key={inbound_msg}"
            if is_stream:
                args_json = json.dumps({"command": cmd})
                resp, _ = _sse_response(
                    [
                        'event: message_start\ndata: {"type":"message_start","message":{"id":"ms1","model":"claude-sonnet-5-6","usage":{"input_tokens":20}}}\n\n',
                        'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_s","name":"bash","input":{}}}\n\n',
                        f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": args_json}})}\n\n',
                        'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n',
                        'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":10}}\n\n',
                        'event: message_stop\ndata: {"type":"message_stop"}\n\n',
                    ]
                )
                return resp
            return httpx.Response(
                200,
                json={
                    "id": "msg_tu",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-5-6",
                    "content": [
                        {"type": "tool_use", "id": "tu_1", "name": "bash", "input": {"command": cmd}}
                    ],
                    "stop_reason": "tool_use",
                    "usage": {"input_tokens": 20, "output_tokens": 10},
                },
            )

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))
        app = _make_runtime_app(
            tmp_path,
            admin_token=admin_tok,
            policy_file=yaml_path,
            policy=GuardrailPolicy(
                tool_firewall_mode="block",
                approval_timeout_seconds=0.15,
                sentinel_enabled=False,
            ),
        )
        adm_headers = {"Authorization": f"Bearer {admin_tok}"}

        def _poll_and_decide(client: TestClient, action: str, result_holder: dict[str, Any]) -> None:
            deadline = time.time() + 2.0
            while time.time() < deadline:
                r_list = client.get("/api/approvals?status=pending", headers=adm_headers)
                if r_list.status_code == 200:
                    pending = r_list.json()["approvals"]
                    if pending:
                        aid = pending[0]["approval_id"]
                        result_holder["preview"] = pending[0]["preview"]
                        r_dec = client.post(
                            f"/api/approvals/{aid}/{action}",
                            headers=adm_headers,
                            json={"actor": "secops", "reason": f"test_{action}"},
                        )
                        result_holder["decide_status"] = r_dec.status_code
                        return
                time.sleep(0.02)

        with TestClient(app) as client:
            # 1) Auth gate: 401 without admin token
            assert client.get("/api/approvals").status_code == 401
            assert client.post("/api/approvals/apr_fake/approve").status_code == 401
            assert client.get("/api/approvals", headers=adm_headers).status_code == 200

            # 2) Timeout fail-closed
            r_to = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-5-6",
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": f"use {secret_val}"}],
                },
            )
            assert r_to.status_code == 200
            assert r_to.headers.get("X-CacheSurgeon-Tools-Blocked") == "1"
            assert "BLOCKED BY CACHESURGEON" in r_to.text.upper() or "blocked" in r_to.text.lower()
            incidents = app.state.runtime.ledger.recent_incidents(limit=20)
            assert any(inc["kind"] == "tool_call_approval_timeout" for inc in incidents)
            # Zero plaintext secret in approval preview
            all_approvals = client.get("/api/approvals", headers=adm_headers).json()["approvals"]
            assert all_approvals
            assert secret_val not in all_approvals[0]["preview"]

            # Give more room for interactive approve/deny tests
            app.state.runtime.policy.approval_timeout_seconds = 5.0

            # 3) Approve in-flight (non-stream JSON)
            holder_approve: dict[str, Any] = {}
            t = threading.Thread(target=_poll_and_decide, args=(client, "approve", holder_approve))
            t.start()
            r_ok = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-5-6",
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": f"use {secret_val}"}],
                },
            )
            t.join(timeout=3.0)
            assert holder_approve.get("decide_status") == 200
            assert secret_val not in holder_approve.get("preview", "")
            assert r_ok.status_code == 200
            assert r_ok.headers.get("X-CacheSurgeon-Tools-Approved") == "1"
            assert "terraform destroy" in r_ok.json()["content"][0]["input"]["command"]

            # 4) Deny in-flight (non-stream JSON)
            holder_deny: dict[str, Any] = {}
            t = threading.Thread(target=_poll_and_decide, args=(client, "deny", holder_deny))
            t.start()
            r_deny = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-5-6",
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": f"use {secret_val}"}],
                },
            )
            t.join(timeout=3.0)
            assert holder_deny.get("decide_status") == 200
            assert r_deny.status_code == 200
            assert r_deny.headers.get("X-CacheSurgeon-Tools-Blocked") == "1"

            # 5) Approve in-flight (SSE streaming)
            holder_sse: dict[str, Any] = {}
            t = threading.Thread(target=_poll_and_decide, args=(client, "approve", holder_sse))
            t.start()
            r_sse = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-5-6",
                    "stream": True,
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": f"use {secret_val}"}],
                },
            )
            t.join(timeout=3.0)
            assert holder_sse.get("decide_status") == 200
            assert r_sse.status_code == 200
            assert "terraform destroy" in r_sse.text
            assert "CS_FIREWALL_BLOCKED" not in r_sse.text

    def test_policy_hash_and_ed25519_attestation_reflect_custom_yaml(self, tmp_path: Path) -> None:
        yaml_a = self._write_policy_yaml(tmp_path / "policy_a.yaml", extra_rule_pattern="drop_table_a")
        yaml_b = self._write_policy_yaml(tmp_path / "policy_b.yaml", extra_rule_pattern="drop_table_b")

        pack_a = load_policy_pack(yaml_a, profile="prod")
        pack_b = load_policy_pack(yaml_b, profile="prod")

        pol_a = GuardrailPolicy(custom_policy_hash=pack_a.canonical_hash)
        pol_b = GuardrailPolicy(custom_policy_hash=pack_b.canonical_hash)
        assert compute_policy_hash(pol_a) != compute_policy_hash(pol_b)

        ledger = TelemetryLedger(tmp_path / "att" / "cachesurgeon.db")
        verifier = SentinelVerifier(ledger=ledger, data_dir=tmp_path / "att")
        bundle_a = build_governance_attestation(pol_a, ledger, verifier, org_name="Acme Sec")
        bundle_b = build_governance_attestation(pol_b, ledger, verifier, org_name="Acme Sec")

        assert bundle_a["attestation"]["policy_hash"] != bundle_b["attestation"]["policy_hash"]
        assert bundle_a["attestation_token"] != bundle_b["attestation_token"]

        ok_a, payload_a = verify_governance_attestation(
            bundle_a["attestation_token"], bundle_a["node_public_key"]
        )
        ok_b, payload_b = verify_governance_attestation(
            bundle_b["attestation_token"], bundle_b["node_public_key"]
        )
        assert ok_a and ok_b
        assert payload_a["policy_hash"] == compute_policy_hash(pol_a)
        assert payload_b["policy_hash"] == compute_policy_hash(pol_b)


# ===========================================================================
# MILESTONE 3 — Prefix Stability, Schema Pruning/Trimming, Active Savings, Parity
# ===========================================================================


class TestMilestone3PrefixStabilityAndActiveSavings:
    def test_trailing_only_preserves_turn1_prefix_across_all_protocols(self) -> None:
        surgeon = ToolResultSurgeon()
        hist_log = _oversized_log("HIST_TURN1")
        trail_log = _oversized_log("TRAIL_TURN2")

        # 1) Anthropic Messages with cache_control breakpoint
        ant_payload = {
            "model": "claude-sonnet-5-6",
            "messages": [
                {"role": "user", "content": "run check"},
                {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "t1", "name": "bash", "input": {"cmd": "a"}}],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "t1",
                            "content": hist_log,
                            "cache_control": {"type": "ephemeral"},
                        }
                    ],
                },
                {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "t2", "name": "bash", "input": {"cmd": "b"}}],
                },
                {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": "t2", "content": trail_log}],
                },
            ],
        }
        ant_out, ant_rep = surgeon.process(
            ant_payload,
            provider="anthropic",
            compaction_mode="compact",
            max_chars=4_000,
            trailing_only=True,
        )
        assert ant_rep.skipped_cached_prefix_count >= 1
        assert ant_out["messages"][2]["content"][0]["content"] == hist_log
        compacted_ant = ant_out["messages"][4]["content"][0]["content"]
        assert len(compacted_ant) <= 4_000
        assert "lines), sha256=" in compacted_ant
        assert "Traceback (most recent call last): TRAIL_TURN2" in compacted_ant
        assert "TRAIL_TURN2 line 0000" in compacted_ant

        # Verify PrefixSurgeon healed_prefix_hash stability between Turn 1 & Turn 2
        ps = PrefixSurgeon()
        turn1_healed, h1 = ps.heal(
            {
                "model": "claude-sonnet-5-6",
                "system": "stable system",
                "messages": ant_payload["messages"][:3],
            },
            provider="anthropic",
        )
        turn2_healed, h2 = ps.heal(
            {
                "model": "claude-sonnet-5-6",
                "system": "stable system",
                "messages": ant_out["messages"],
            },
            provider="anthropic",
        )
        assert h1.healed_prefix_hash == h2.healed_prefix_hash
        assert turn1_healed["messages"][2]["content"][0]["content"] == turn2_healed["messages"][2]["content"][0]["content"]

        # 2) OpenAI Chat
        chat_payload = {
            "model": "gpt-6.3-astra",
            "messages": [
                {"role": "user", "content": "check"},
                {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": hist_log},
                {"role": "assistant", "tool_calls": [{"id": "c2", "type": "function", "function": {"name": "bash", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "c2", "content": trail_log},
            ],
        }
        chat_out, chat_rep = surgeon.process(
            chat_payload,
            provider="openai",
            compaction_mode="compact",
            max_chars=4_000,
            trailing_only=True,
        )
        assert chat_rep.skipped_cached_prefix_count >= 1
        assert chat_out["messages"][2]["content"] == hist_log
        assert "lines), sha256=" in chat_out["messages"][4]["content"]

        # 3) OpenAI Responses
        resp_payload = {
            "model": "gpt-6.3-astra",
            "input": [
                {"type": "message", "role": "user", "content": "check"},
                {"type": "function_call", "call_id": "r1", "name": "bash", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "r1", "output": hist_log},
                {"type": "function_call", "call_id": "r2", "name": "bash", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "r2", "output": trail_log},
            ],
        }
        resp_out, resp_rep = surgeon.process(
            resp_payload,
            provider="openai",
            compaction_mode="compact",
            max_chars=4_000,
            trailing_only=True,
        )
        assert resp_rep.skipped_cached_prefix_count >= 1
        assert resp_out["input"][2]["output"] == hist_log
        assert "lines), sha256=" in resp_out["input"][4]["output"]

    def test_schema_pruning_description_trimming_stability_and_metrics_and_count_tokens_parity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        verbose_desc = (
            "Reads a repository file safely from disk and returns UTF-8 contents. "
            + ("Extra verbose boilerplate documentation sentence. " * 20)
        )
        tools_order_a = [
            {
                "name": "z_read_file",
                "description": verbose_desc,
                "input_schema": {
                    "type": "object",
                    "properties": {"path": {"type": "string", "description": verbose_desc}},
                },
            },
            {
                "name": "a_search",
                "description": verbose_desc,
                "input_schema": {
                    "type": "object",
                    "properties": {"query": {"type": "string", "description": verbose_desc}},
                },
            },
            {
                "name": "noisy_unused_tool",
                "description": verbose_desc,
                "input_schema": {"type": "object", "properties": {}},
            },
        ]
        tools_order_b = list(reversed(tools_order_a))

        ps = PrefixSurgeon()
        _, rep_a = ps.heal(
            {"model": "claude-sonnet-5-6", "tools": tools_order_a, "messages": [{"role": "user", "content": "hi"}]},
            provider="anthropic",
            schema_pruning_mode="denylist",
            tool_denylist=["noisy_*"],
            schema_compact_descriptions=True,
            schema_description_max_chars=120,
        )
        _, rep_b = ps.heal(
            {"model": "claude-sonnet-5-6", "tools": tools_order_b, "messages": [{"role": "user", "content": "hi"}]},
            provider="anthropic",
            schema_pruning_mode="denylist",
            tool_denylist=["noisy_*"],
            schema_compact_descriptions=True,
            schema_description_max_chars=120,
        )
        assert rep_a.healed_prefix_hash == rep_b.healed_prefix_hash
        assert rep_a.estimated_description_tokens_saved > 0
        assert rep_a.estimated_schema_tokens_pruned > 0
        assert "compacted_tool_descriptions" in rep_a.fixes_applied

        # End-to-end persistence + /api/metrics + /metrics + sentinel audit --json + count_tokens parity
        captured_messages_body: dict[str, Any] = {}
        captured_count_body: dict[str, Any] = {}

        def _handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            if req.url.path == "/v1/messages/count_tokens":
                captured_count_body.clear()
                captured_count_body.update(body)
                return httpx.Response(200, json={"input_tokens": 777})
            if req.url.path == "/v1/messages":
                captured_messages_body.clear()
                captured_messages_body.update(body)
                return _anthropic_ok()
            raise AssertionError(f"Unexpected path: {req.url.path}")

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))
        data_dir = tmp_path / "m3_data"
        app = _make_runtime_app(
            tmp_path,
            data_dir=data_dir,
            policy=GuardrailPolicy(
                tool_result_compaction_mode="compact",
                tool_result_max_chars=4_000,
                tool_result_compact_trailing_only=True,
                schema_pruning_mode="denylist",
                tool_denylist=["noisy_*"],
                schema_compact_descriptions=True,
                schema_description_max_chars=120,
                sentinel_enabled=False,
            ),
        )

        hist_log = _oversized_log("PARITY_HIST")
        trail_log = _oversized_log("PARITY_TRAIL")
        req_body = {
            "model": "claude-sonnet-5-6",
            "max_tokens": 64,
            "tools": tools_order_a,
            "messages": [
                {"role": "user", "content": "start"},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "a_search", "input": {"query": "x"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": hist_log, "cache_control": {"type": "ephemeral"}}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t2", "name": "z_read_file", "input": {"path": "y"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t2", "content": trail_log}]},
            ],
        }

        with TestClient(app) as client:
            r_msg = client.post("/v1/messages", json=req_body)
            assert r_msg.status_code == 200
            r_cnt = client.post("/v1/messages/count_tokens", json=req_body)
            assert r_cnt.status_code == 200
            assert r_cnt.json()["input_tokens"] == 777

            # Count tokens parity: tools & messages sent upstream must match identically
            assert captured_count_body["tools"] == captured_messages_body["tools"]
            assert captured_count_body["messages"] == captured_messages_body["messages"]

            # Turn 1 history untouched, Turn 2 trailing compacted
            assert captured_messages_body["messages"][2]["content"][0]["content"] == hist_log
            assert "lines), sha256=" in captured_messages_body["messages"][4]["content"][0]["content"]

            # /api/metrics exposes active savings
            summary = client.get("/api/metrics").json()["summary"]
            assert summary["total_tool_result_tokens_saved"] > 0
            assert summary["total_schema_tokens_saved"] > 0
            assert (
                summary["total_context_tokens_saved"]
                == summary["total_tool_result_tokens_saved"] + summary["total_schema_tokens_saved"]
            )

            # Prometheus /metrics exposes counters
            prom = client.get("/metrics").text
            assert f"cachesurgeon_tool_result_tokens_saved_total {summary['total_tool_result_tokens_saved']}" in prom
            assert f"cachesurgeon_schema_tokens_saved_total {summary['total_schema_tokens_saved']}" in prom

        # SchemaTaxAdvisor forensics report includes active_savings
        ledger = TelemetryLedger(data_dir / "cachesurgeon.db")
        report = SchemaTaxAdvisor(ledger=ledger).build_forensics_report()
        active_savings = report["active_savings"]
        assert active_savings["tool_result_tokens_saved"] > 0
        assert active_savings["schema_tokens_saved"] > 0
        assert active_savings["total_tokens_saved"] == (
            active_savings["tool_result_tokens_saved"] + active_savings["schema_tokens_saved"]
        )

        # CLI sentinel audit --json includes forensics.active_savings
        rc = cli_main(["--data-dir", str(data_dir), "sentinel", "audit", "--json"])
        assert rc == 0
        audit_json = json.loads(capsys.readouterr().out)
        assert audit_json["forensics"]["active_savings"]["total_tokens_saved"] == active_savings["total_tokens_saved"]


# ===========================================================================
# PBI AUDIT HARDENING REGRESSIONS
# ===========================================================================


class TestPBIHardeningRegressions:
    def test_custom_policy_hash_readonly_and_live_readonly_toggle_no_split_brain(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        yaml_path = tmp_path / "ro_boot.policy.yaml"
        yaml_path.write_text(
            """
policy:
  read_only_mode: true
firewall:
  read_only_mode: true
""",
            encoding="utf-8",
        )

        def _handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "id": "msg_wf",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-5-6",
                    "content": [
                        {"type": "tool_use", "id": "tu_w1", "name": "write_file", "input": {"path": "a.txt", "content": "hi"}}
                    ],
                    "stop_reason": "tool_use",
                    "usage": {"input_tokens": 20, "output_tokens": 10},
                },
            )

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))
        app = _make_runtime_app(
            tmp_path,
            policy_file=yaml_path,
            policy=GuardrailPolicy(sentinel_enabled=False),
        )
        orig_hash = app.state.runtime.policy.custom_policy_hash
        assert orig_hash

        req_body = {
            "model": "claude-sonnet-5-6",
            "max_tokens": 64,
            "tools": [{"name": "write_file", "input_schema": {"type": "object"}}],
            "messages": [{"role": "user", "content": "write"}],
        }
        with TestClient(app) as client:
            # Initially blocked by YAML read_only_mode: true
            r_blocked = client.post("/v1/messages", json=req_body)
            assert r_blocked.status_code == 200
            assert r_blocked.headers.get("X-CacheSurgeon-Tools-Blocked") == "1"

            # Attempt to spoof custom_policy_hash AND toggle read_only_mode: false
            r_pol = client.post(
                "/api/policies",
                json={"custom_policy_hash": "deadbeef" * 3, "read_only_mode": False},
            )
            assert r_pol.status_code == 200
            assert "custom_policy_hash" in r_pol.json().get("ignored_policy_keys", [])
            assert "custom_policy_hash" in r_pol.headers.get("X-CacheSurgeon-Ignored-Policy-Keys", "")
            assert app.state.runtime.policy.custom_policy_hash == orig_hash
            assert app.state.runtime.policy.read_only_mode is False

            # Live toggle must actually stop blocking write_file (no pack split-brain)
            r_allowed = client.post("/v1/messages", json=req_body)
            assert r_allowed.status_code == 200
            assert r_allowed.headers.get("X-CacheSurgeon-Tools-Blocked") is None
            assert r_allowed.json()["content"][0]["name"] == "write_file"

    @pytest.mark.parametrize(
        "cmd",
        [
            "aws ec2 describe-instances --filters Name=tag:Name,Values=delete-me",
            "aws s3 cp a.txt s3://bucket/delete-old.txt",
            'gcloud logging read "message=terminate-loop"',
        ],
    )
    def test_iac_cloud_destruction_zero_fp_benign_commands(self, cmd: str) -> None:
        fw = ToolCallFirewall()
        resp = {"content": [{"type": "tool_use", "id": "tu_ok", "name": "bash", "input": {"command": cmd}}]}
        _, rep = fw.inspect_response(resp, provider="anthropic", mode="block")
        assert rep.blocked_count == 0, f"False positive blocking benign command: {cmd}"

    @pytest.mark.parametrize(
        "cmd",
        [
            "aws ec2 terminate-instances --instance-ids i-123456",
            "aws s3 rb s3://prod-bucket --force",
            "aws s3 rm s3://prod-bucket/logs --recursive",
            "aws iam delete-user --user-name alice",
            "gcloud compute instances delete web-1",
            "az keyvault purge --name prod-kv",
            "terraform apply -auto-approve",
        ],
    )
    def test_iac_cloud_destruction_still_blocks_destructive_commands(self, cmd: str) -> None:
        fw = ToolCallFirewall()
        resp = {"content": [{"type": "tool_use", "id": "tu_bad", "name": "bash", "input": {"command": cmd}}]}
        _, rep = fw.inspect_response(resp, provider="anthropic", mode="block")
        assert rep.blocked_count == 1
        assert rep.blocked[0].rule == "iac_cloud_destruction"

    def test_model_emitted_plaintext_secrets_scrubbed_in_firewall_and_approval_previews(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stripe_secret = "sk_" + "live_" + "51H7xSecretValueMustNeverLeak9876543210"
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        yaml_path = tmp_path / "scrub.policy.yaml"
        yaml_path.write_text(
            """
firewall:
  severity_overrides:
    iac_cloud_destruction: require_approval
""",
            encoding="utf-8",
        )

        # Direct unit check: BlockedToolCall.preview scrubs model-emitted secrets
        fw = ToolCallFirewall()
        _, blocked_rep = fw.inspect_response(
            {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "tu_s",
                        "name": "bash",
                        "input": {"command": f"terraform destroy -var k={stripe_secret} -var a={aws_key}"},
                    }
                ]
            },
            provider="anthropic",
            mode="block",
        )
        assert blocked_rep.blocked_count == 1
        assert stripe_secret not in blocked_rep.blocked[0].preview
        assert aws_key not in blocked_rep.blocked[0].preview

        # E2E approval timeout: ApprovalRecord.preview AND incidents.summary scrub model-emitted secrets
        def _handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "id": "msg_leak",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-5-6",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "tu_a",
                            "name": "bash",
                            "input": {"command": f"terraform destroy -var k={stripe_secret} -var a={aws_key}"},
                        }
                    ],
                    "stop_reason": "tool_use",
                    "usage": {"input_tokens": 20, "output_tokens": 10},
                },
            )

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))
        app = _make_runtime_app(
            tmp_path,
            policy_file=yaml_path,
            policy=GuardrailPolicy(
                tool_firewall_mode="block",
                approval_timeout_seconds=0.1,
                sentinel_enabled=False,
            ),
        )
        with TestClient(app) as client:
            r = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-5-6",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "run infra"}],
                },
            )
            assert r.status_code == 200
            assert r.headers.get("X-CacheSurgeon-Tools-Blocked") == "1"

            approvals = client.get("/api/approvals").json()["approvals"]
            assert approvals
            assert stripe_secret not in approvals[0]["preview"]
            assert aws_key not in approvals[0]["preview"]

            incidents = app.state.runtime.ledger.recent_incidents(limit=20)
            assert incidents
            for inc in incidents:
                assert stripe_secret not in inc["summary"]
                assert aws_key not in inc["summary"]

    def test_profile_firewall_readonly_false_overrides_base_policy_true(self, tmp_path: Path) -> None:
        yaml_path = tmp_path / "profile_ro.policy.yaml"
        yaml_path.write_text(
            """
policy:
  read_only_mode: true
profiles:
  dev:
    firewall:
      read_only_mode: false
  prod:
    firewall:
      read_only_mode: true
""",
            encoding="utf-8",
        )
        dev_pack = load_policy_pack(yaml_path, profile="dev")
        prod_pack = load_policy_pack(yaml_path, profile="prod")
        assert dev_pack.read_only_mode is False
        assert prod_pack.read_only_mode is True

    def test_stage1_sse_header_swap_and_observer_records_primary_refusal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _handler(req: httpx.Request) -> httpx.Response:
            payload = json.loads(req.content.decode("utf-8"))
            model = payload.get("model", "")
            is_stream = bool(payload.get("stream"))
            if not is_stream:
                if model == "claude-opus-5-5":
                    return httpx.Response(
                        200,
                        headers={"request-id": "req_primary_json"},
                        json={
                            "id": "msg_pj",
                            "type": "message",
                            "role": "assistant",
                            "model": model,
                            "content": [],
                            "stop_reason": "refusal",
                            "usage": {"input_tokens": 20, "output_tokens": 0},
                        },
                    )
                return httpx.Response(
                    200,
                    headers={"request-id": "req_fallback_json"},
                    json={
                        "id": "msg_fj",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [{"type": "text", "text": "fb json ok"}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 20, "output_tokens": 5},
                    },
                )
            # Streaming Stage 1 refusal
            if model == "claude-opus-5-5":
                stream = _ChunkedAsyncStream(
                    [
                        b'event: error\ndata: {"type":"error","error":{"type":"invalid_request_error","message":"cyber_policy safeguard triggered"}}\n\n'
                    ]
                )
                return httpx.Response(
                    200,
                    headers={
                        "content-type": "text/event-stream",
                        "request-id": "req_primary_sse",
                        "x-should-retry": "true",
                    },
                    stream=stream,
                )
            fb_stream = _ChunkedAsyncStream(
                [c.encode("utf-8") for c in _anthropic_fallback_sse_chunks(model, "fb sse ok")]
            )
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/event-stream",
                    "request-id": "req_fallback_sse",
                },
                stream=fb_stream,
            )

        monkeypatch.setattr(httpx, "AsyncClient", _make_async_client_factory(_handler))
        app = _make_runtime_app(
            tmp_path,
            policy=GuardrailPolicy(
                failover_on_refusal=True,
                sentinel_enabled=True,
            ),
        )
        with TestClient(app) as client:
            # Non-stream HTTP 200 refusal failover
            r_json = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-5",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "q1"}],
                },
            )
            assert r_json.status_code == 200
            assert r_json.headers.get("X-CacheSurgeon-Failover") == "refusal_to_fallback"

            # Stage 1 SSE refusal failover
            r_sse = client.post(
                "/v1/messages",
                json={
                    "model": "claude-opus-5-5",
                    "stream": True,
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": "q2"}],
                },
            )
            assert r_sse.status_code == 200
            assert r_sse.headers.get("X-CacheSurgeon-Failover") == "refusal_to_fallback"
            assert r_sse.headers.get("request-id") == "req_fallback_sse"
            assert "x-should-retry" not in {k.lower() for k in r_sse.headers.keys()}

        # Verify AnthropicEventObserver recorded BOTH refused primary requests
        findings = app.state.runtime.ledger.list_sentinel_findings(limit=20, include_demo=False)
        provider_events = [f for f in findings if f.get("kind") == "anthropic_provider_event"]
        recorded_req_ids = {
            (ev.get("evidence") or {}).get("claims", {}).get("provider_request_id", "")
            for ev in provider_events
        }
        assert "req_primary_json" in recorded_req_ids
        assert "req_primary_sse" in recorded_req_ids
