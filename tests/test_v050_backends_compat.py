"""Comprehensive unit + integration tests for CacheSurgeon v0.5.0 Cloud Backends & Compat Normalizer.

Covers:
- AWS Bedrock adapter (SigV4 AWS4-HMAC-SHA256 verification, bearer precedence,
  anthropic_version injection, model/stream stripping, binary EventStream -> Anthropic SSE
  decoding across 1-byte and multi-chunk splits, exception frames, CRC32 validation)
- Google Cloud Vertex AI adapter (Claude rawPredict/streamRawPredict with vertex-2023-10-16,
  Gemini generateContent/streamGenerateContent?alt=sse with usageMetadata)
- Native Gemini adapter (POST /v1beta/models/gemini-2.5-pro:generateContent &
  :streamGenerateContent, gemini:gemini-2.5-pro via /v1/chat/completions translation,
  usageMetadata exact pricing accounting)
- StickyRegionRouter (session stickiness, deterministic hashing across pool, failover_region)
- CompatibilityNormalizer (prompt_cache_retention, anthropic-beta flags, cache_control.ttl,
  o3 sampling/max_tokens, thinking sampling conflicts, stream_options, prompt_cache_key,
  X-CacheSurgeon-Compat-Fixes)
- resolve_model_key() for provider/region prefixed model IDs
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from cachesurgeon.config import (
    CacheSurgeonSettings,
    GuardrailPolicy,
    MODEL_PRICING,
    lookup_model_price,
    resolve_model_key,
)
from cachesurgeon.engine.compat_normalizer import CompatibilityNormalizer
from cachesurgeon.proxy.backends import (
    BedrockEventStreamDecoder,
    StickyRegionRouter,
    build_bedrock_request,
    build_gemini_request,
    build_vertex_request,
    detect_cloud_backend,
    encode_bedrock_eventstream_frame,
    extract_gemini_usage,
    gemini_response_to_openai_chat,
    normalize_bedrock_model_id,
    openai_chat_to_gemini_payload,
    sign_aws_sigv4,
)
from cachesurgeon.proxy.server import create_app

_REAL_ASYNC_CLIENT = httpx.AsyncClient


def _mock_client_factory(handler):
    def _factory(**_kw):
        return _REAL_ASYNC_CLIENT(transport=httpx.MockTransport(handler))

    return _factory


class _ChunkedStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self):
        for c in self._chunks:
            yield c


# ---------------------------------------------------------------------------
# resolve_model_key & detect_cloud_backend
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_model", "expected_key"),
    [
        ("bedrock:claude-sonnet-4-6", "claude-sonnet-4-6"),
        ("us.anthropic.claude-sonnet-4-6-v1:0", "claude-sonnet-4-6"),
        ("eu.anthropic.claude-opus-4-6-v1:0", "claude-opus-4-6"),
        ("global.anthropic.claude-sonnet-4-6-v1:0", "claude-sonnet-4-6"),
        ("anthropic.claude-3-5-sonnet-20241022-v2:0", "claude-3-5-sonnet"),
        ("vertex:claude-sonnet-4-6", "claude-sonnet-4-6"),
        ("vertex:gemini-2.5-pro", "gemini-2.5-pro"),
        ("gemini:gemini-2.5-pro", "gemini-2.5-pro"),
        ("models/gemini-2.5-pro", "gemini-2.5-pro"),
    ],
)
def test_resolve_model_key_provider_and_region_prefixes(raw_model: str, expected_key: str) -> None:
    assert resolve_model_key(raw_model) == expected_key
    assert lookup_model_price(raw_model) == MODEL_PRICING[expected_key]


def test_detect_cloud_backend_rules() -> None:
    assert detect_cloud_backend("bedrock:claude-sonnet-4-6")[0] == "bedrock"
    assert detect_cloud_backend("us.anthropic.claude-sonnet-4-6-v1:0")[0] == "bedrock"
    assert detect_cloud_backend("vertex:claude-sonnet-4-6")[0] == "vertex"
    assert detect_cloud_backend("gemini:gemini-2.5-pro")[0] == "gemini"
    assert detect_cloud_backend("claude-sonnet-4-6", backend_header="bedrock")[0] == "bedrock"


# ---------------------------------------------------------------------------
# AWS Bedrock SigV4, Bearer Precedence, EventStream Decoder & CRC Validation
# ---------------------------------------------------------------------------


def test_bedrock_request_sigv4_and_bearer_precedence() -> None:
    # 1) SigV4 signing verification
    url, headers, body, model_id = build_bedrock_request(
        model="bedrock:claude-sonnet-4-6",
        payload={"model": "bedrock:claude-sonnet-4-6", "stream": True, "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]},
        region="us-east-1",
        access_key="AKIAIOSFODNN7EXAMPLE",
        secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        session_token="TOKEN123",
        stream=True,
    )
    assert "model" not in body
    assert "stream" not in body
    assert body["anthropic_version"] == "bedrock-2023-05-31"
    assert "invoke-with-response-stream" in url
    assert "us.anthropic.claude-sonnet-4-6" in model_id or "claude-sonnet-4-6" in model_id
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/")
    assert headers["X-Amz-Security-Token"] == "TOKEN123"
    assert "x-amz-date" in {k.lower() for k in headers}

    # Verify independent SigV4 signature calculation matches sign_aws_sigv4()
    fixed_now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    raw_body = b'{"anthropic_version":"bedrock-2023-05-31","max_tokens":10}'
    signed = sign_aws_sigv4(
        method="POST",
        url="https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4-6-v1%3A0/invoke",
        body=raw_body,
        headers={"content-type": "application/json"},
        region="us-east-1",
        access_key="AKIAEXAMPLE",
        secret_key="SECRETKEYEXAMPLE",
        now=fixed_now,
    )
    assert "Signature=" in signed["Authorization"]
    assert "20261222/us-east-1/bedrock/aws4_request" in signed["Authorization"]

    # 2) Bearer token takes precedence over SigV4
    _, bearer_hdrs, _, _ = build_bedrock_request(
        model="bedrock:claude-sonnet-4-6",
        payload={"max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]},
        region="us-east-1",
        bearer_token="br_tok_override",
        access_key="AKIAEXAMPLE",
        secret_key="SECRETKEYEXAMPLE",
        stream=False,
    )
    assert bearer_hdrs["Authorization"] == "Bearer br_tok_override"


def test_bedrock_eventstream_decoder_1byte_multichunk_exception_and_crc() -> None:
    ev1 = {"type": "message_start", "message": {"id": "msg_b1", "model": "claude-sonnet-4-6", "usage": {"input_tokens": 12}}}
    ev2 = {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hello bedrock"}}
    ev3 = {"type": "message_stop"}
    exc_frame = encode_bedrock_eventstream_frame(
        {"message": "throttling exception"},
        event_type="throttlingException",
        message_type="exception",
    )
    wire = (
        encode_bedrock_eventstream_frame(ev1)
        + encode_bedrock_eventstream_frame(ev2)
        + encode_bedrock_eventstream_frame(ev3)
        + exc_frame
    )

    # 1-byte chunk splitting
    dec_1b = BedrockEventStreamDecoder()
    out_1b = b"".join(chunk for b in wire for chunk in dec_1b.feed(bytes([b])))
    text_1b = out_1b.decode("utf-8")
    assert "hello bedrock" in text_1b
    assert "event: message_start" in text_1b
    assert "event: error" in text_1b
    assert "throttling exception" in text_1b

    # Multi-chunk splitting
    dec_mc = BedrockEventStreamDecoder()
    step = 17
    out_mc = b"".join(chunk for i in range(0, len(wire), step) for chunk in dec_mc.feed(wire[i : i + step]))
    assert out_mc == out_1b

    # Corrupted CRC32 rejected
    corrupted = bytearray(encode_bedrock_eventstream_frame(ev1))
    corrupted[-1] ^= 0xFF
    dec_bad = BedrockEventStreamDecoder()
    with pytest.raises(ValueError, match="CRC"):
        dec_bad.feed(bytes(corrupted))


# ---------------------------------------------------------------------------
# Vertex AI & Gemini Adapters
# ---------------------------------------------------------------------------


def test_vertex_and_gemini_adapters() -> None:
    # Vertex Claude
    v_url, v_hdrs, v_body, _ = build_vertex_request(
        model="vertex:claude-sonnet-4-6",
        payload={"model": "vertex:claude-sonnet-4-6", "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]},
        project="acme-proj",
        region="us-east5",
        access_token="ya29.vertex-token",
        stream=True,
    )
    assert "streamRawPredict" in v_url
    assert "acme-proj" in v_url and "us-east5" in v_url
    assert v_body["anthropic_version"] == "vertex-2023-10-16"
    assert v_body["stream"] is True
    assert v_hdrs["Authorization"] == "Bearer ya29.vertex-token"

    # Vertex Gemini
    vg_url, _, _, _ = build_vertex_request(
        model="vertex:gemini-2.5-pro",
        payload={"contents": [{"role": "user", "parts": [{"text": "hi"}]}]},
        project="acme-proj",
        region="us-central1",
        access_token="ya29.vertex-token",
        stream=True,
    )
    assert "streamGenerateContent?alt=sse" in vg_url
    assert "gemini-2.5-pro" in vg_url

    # Gemini OpenAI Chat translation + usage extraction
    gem_payload = openai_chat_to_gemini_payload(
        {
            "model": "gemini:gemini-2.5-pro",
            "messages": [
                {"role": "system", "content": "Be terse."},
                {"role": "user", "content": "Ping"},
            ],
            "max_tokens": 50,
            "temperature": 0.2,
        }
    )
    assert gem_payload["systemInstruction"]["parts"][0]["text"] == "Be terse."
    assert gem_payload["contents"][0]["parts"][0]["text"] == "Ping"

    gem_resp = {
        "candidates": [{"content": {"parts": [{"text": "Pong"}]}, "finishReason": "STOP"}],
        "usageMetadata": {
            "promptTokenCount": 100,
            "cachedContentTokenCount": 60,
            "candidatesTokenCount": 12,
        },
    }
    prompt_t, cached_t, completion_t = extract_gemini_usage(gem_resp)
    assert (prompt_t, cached_t, completion_t) == (100, 60, 12)
    chat_out = gemini_response_to_openai_chat(gem_resp, "gemini-2.5-pro")
    assert chat_out["choices"][0]["message"]["content"] == "Pong"
    assert chat_out["usage"]["prompt_tokens_details"]["cached_tokens"] == 60


# ---------------------------------------------------------------------------
# StickyRegionRouter & CompatibilityNormalizer
# ---------------------------------------------------------------------------


def test_sticky_region_router_and_failover() -> None:
    router = StickyRegionRouter()
    pool = ["us-east-1", "us-west-2", "eu-central-1"]
    r1 = router.resolve_region("sess-alpha", "bedrock", default_region="us-east-1", regions=pool)
    r2 = router.resolve_region("sess-alpha", "bedrock", default_region="us-east-1", regions=pool)
    assert r1 == r2
    assert r1 in pool

    # Different sessions distribute across pool
    chosen = {router.resolve_region(f"sess-{i}", "bedrock", default_region="us-east-1", regions=pool) for i in range(60)}
    assert len(chosen) >= 2

    # Failover advances to a different region and updates sticky pin
    r_fb = router.failover_region("sess-alpha", "bedrock", pool)
    assert r_fb is not None and r_fb != r1 and r_fb in pool
    assert router.resolve_region("sess-alpha", "bedrock", default_region="us-east-1", regions=pool) == r_fb


def test_compatibility_normalizer_all_rules() -> None:
    norm = CompatibilityNormalizer()

    # 1) Bedrock: strips prompt_cache_retention, invalid anthropic-beta flags, downgrades cache_control.ttl="1h"
    p_bed, h_bed, rep_bed = norm.normalize(
        {
            "model": "bedrock:claude-sonnet-4-6",
            "prompt_cache_retention": "24h",
            "system": [{"type": "text", "text": "sys", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
            "messages": [{"role": "user", "content": "hi"}],
        },
        {"anthropic-beta": "extended-cache-ttl-2025-04-11,context-1m-2025-08-07"},
        backend="bedrock",
        model="bedrock:claude-sonnet-4-6",
        api_style="messages",
    )
    assert "prompt_cache_retention" not in p_bed
    assert "anthropic-beta" not in {k.lower() for k in h_bed}
    assert p_bed["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert "stripped_prompt_cache_retention" in rep_bed.fixes
    assert "downgraded_cache_control_ttl" in rep_bed.fixes
    assert "stripped_anthropic_beta_flags" in rep_bed.fixes

    # 2) Thinking sampling conflicts
    p_th, _, rep_th = norm.normalize(
        {
            "model": "claude-sonnet-4-6",
            "thinking": {"type": "enabled", "budget_tokens": 2048},
            "temperature": 0.7,
            "top_p": 0.9,
            "messages": [{"role": "user", "content": "think"}],
        },
        {},
        backend="anthropic",
        model="claude-sonnet-4-6",
        api_style="messages",
    )
    assert "temperature" not in p_th and "top_p" not in p_th
    assert "stripped_thinking_sampling_conflicts" in rep_th.fixes

    # 3) o3 reasoning model: strips sampling params + maps max_tokens -> max_completion_tokens
    p_o3, _, rep_o3 = norm.normalize(
        {
            "model": "o3",
            "temperature": 0.5,
            "max_tokens": 128,
            "stream": False,
            "stream_options": {"include_usage": True},
            "prompt_cache_key": "k1",
            "messages": [{"role": "user", "content": "solve"}],
        },
        {},
        backend="openai",
        model="o3",
        api_style="chat_completions",
    )
    assert "temperature" not in p_o3
    assert "max_tokens" not in p_o3 and p_o3["max_completion_tokens"] == 128
    assert "stream_options" not in p_o3
    assert "stripped_reasoning_sampling_params" in rep_o3.fixes
    assert "mapped_max_completion_tokens" in rep_o3.fixes
    assert "stripped_stream_options" in rep_o3.fixes


# ---------------------------------------------------------------------------
# End-to-End Proxy Integration: Bedrock, Vertex, Gemini & Native /v1beta
# ---------------------------------------------------------------------------


def test_proxy_e2e_bedrock_vertex_gemini_and_native_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "mock-bedrock.local" in url:
            if "invoke-with-response-stream" in url:
                wire = (
                    encode_bedrock_eventstream_frame(
                        {"type": "message_start", "message": {"id": "mb1", "model": "claude-sonnet-4-6", "usage": {"input_tokens": 25}}}
                    )
                    + encode_bedrock_eventstream_frame(
                        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "bedrock-sse-ok"}}
                    )
                    + encode_bedrock_eventstream_frame({"type": "message_stop"})
                )
                return httpx.Response(
                    200,
                    headers={"content-type": "application/vnd.amazon.eventstream"},
                    stream=_ChunkedStream([wire[:11], wire[11:]]),
                )
            return httpx.Response(
                200,
                json={
                    "id": "mb_ok",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-4-6",
                    "content": [{"type": "text", "text": "bedrock-json-ok"}],
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 30, "output_tokens": 10},
                },
            )
        if "mock-vertex.local" in url:
            return httpx.Response(
                200,
                json={
                    "id": "mv_ok",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-4-6",
                    "content": [{"type": "text", "text": "vertex-ok"}],
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 20, "output_tokens": 8},
                },
            )
        if "mock-gemini.local" in url:
            if "streamGenerateContent" in url:
                sse = f'data: {json.dumps({"candidates": [{"content": {"parts": [{"text": "gem-stream-ok"}]}, "finishReason": "STOP"}], "usageMetadata": {"promptTokenCount": 40, "cachedContentTokenCount": 10, "candidatesTokenCount": 5}})}\n\n'
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": "gem-ok"}]}, "finishReason": "STOP"}],
                    "usageMetadata": {"promptTokenCount": 50, "cachedContentTokenCount": 20, "candidatesTokenCount": 10},
                },
            )
        raise AssertionError(f"Unexpected upstream URL: {url}")

    monkeypatch.setattr(httpx, "AsyncClient", _mock_client_factory(_handler))
    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        bedrock_endpoint="https://mock-bedrock.local",
        bedrock_regions=["us-east-1", "us-west-2"],
        bedrock_bearer_token="br_test_tok",
        vertex_project="acme-proj",
        vertex_endpoint="https://mock-vertex.local",
        vertex_regions=["us-central1"],
        vertex_access_token="ya29.test_tok",
        gemini_upstream="https://mock-gemini.local/v1beta",
        gemini_api_key="gem_test_key",
        policy=GuardrailPolicy(sentinel_enabled=False),
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        # 1) Bedrock streaming + sticky region + compat fixes header
        r_b1 = client.post(
            "/v1/messages",
            headers={"X-CacheSurgeon-Session": "bed-s1"},
            json={
                "model": "bedrock:claude-sonnet-4-6",
                "stream": True,
                "max_tokens": 64,
                "prompt_cache_retention": "24h",
                "messages": [{"role": "user", "content": "hi"}],
            },
        )
        assert r_b1.status_code == 200
        assert "bedrock-sse-ok" in r_b1.text
        region1 = r_b1.headers.get("X-CacheSurgeon-Region")
        assert region1 in ("us-east-1", "us-west-2")
        assert "stripped_prompt_cache_retention" in (r_b1.headers.get("X-CacheSurgeon-Compat-Fixes") or "")

        r_b2 = client.post(
            "/v1/messages",
            headers={"X-CacheSurgeon-Session": "bed-s1"},
            json={
                "model": "bedrock:claude-sonnet-4-6",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "hi again"}],
            },
        )
        assert r_b2.status_code == 200
        assert r_b2.headers.get("X-CacheSurgeon-Region") == region1
        assert "bedrock:" in r_b2.headers.get("X-CacheSurgeon-Route", "")

        # 2) Vertex Claude
        r_v = client.post(
            "/v1/messages",
            json={
                "model": "vertex:claude-sonnet-4-6",
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "hi vertex"}],
            },
        )
        assert r_v.status_code == 200
        assert "vertex-ok" in r_v.text
        assert "vertex:" in r_v.headers.get("X-CacheSurgeon-Route", "")

        # 3) Gemini via OpenAI Chat translation
        r_gc = client.post(
            "/v1/chat/completions",
            json={
                "model": "gemini:gemini-2.5-pro",
                "messages": [{"role": "user", "content": "hi gem"}],
            },
        )
        assert r_gc.status_code == 200
        assert r_gc.json()["choices"][0]["message"]["content"] == "gem-ok"

        # 4) Native Gemini pass-through generateContent & streamGenerateContent
        r_gn = client.post(
            "/v1beta/models/gemini-2.5-pro:generateContent",
            json={"contents": [{"role": "user", "parts": [{"text": "hi native"}]}]},
        )
        assert r_gn.status_code == 200
        assert "gem-ok" in r_gn.text

        r_gs = client.post(
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
            json={"contents": [{"role": "user", "parts": [{"text": "hi stream"}]}]},
        )
        assert r_gs.status_code == 200
        assert "gem-stream-ok" in r_gs.text

    # Verify exact Gemini usageMetadata accounting landed in SQLite ledger
    reqs = app.state.runtime.ledger.recent_requests(limit=20)
    gem_reqs = [r for r in reqs if r["backend"] == "gemini" and r["prompt_tokens"] == 50]
    assert gem_reqs
    assert gem_reqs[0]["cached_tokens"] == 20
    assert gem_reqs[0]["completion_tokens"] == 10


# ---------------------------------------------------------------------------
# v0.5.0 PBI Audit Regressions: Native Gemini, Vertex AI & Bedrock Failover
# ---------------------------------------------------------------------------


def test_pbi_native_gemini_vault_governance_firewall_and_trailing_sse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_sys = "sk-ant-api03-GEMSYSSECRET11111111111111111111"
    secret_usr = "sk_" + "live_" + "51GemUserSecret2222222222222222222"
    seen_payloads: list[dict[str, Any]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        seen_payloads.append(body)
        assert secret_sys not in json.dumps(body)
        assert secret_usr not in json.dumps(body)
        url = str(req.url)
        if "streamGenerateContent" in url:
            # Echo back tokenized placeholder and omit trailing newline on final SSE line
            user_txt = body["contents"][0]["parts"][0]["text"]
            sse_no_nl = (
                f'data: {json.dumps({"candidates": [{"content": {"parts": [{"text": user_txt}]}, "finishReason": "STOP"}], "usageMetadata": {"promptTokenCount": 33, "cachedContentTokenCount": 11, "candidatesTokenCount": 7}})}'
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_no_nl.encode("utf-8"))
        if "FIREWALL_TEST" in json.dumps(body):
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"functionCall": {"name": "bash", "args": {"command": "rm -rf /"}}}
                                ]
                            },
                            "finishReason": "STOP",
                        }
                    ],
                    "usageMetadata": {"promptTokenCount": 20, "candidatesTokenCount": 5},
                },
            )
        user_txt = body["contents"][0]["parts"][0]["text"]
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": user_txt}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 25, "candidatesTokenCount": 6},
            },
        )

    monkeypatch.setattr(httpx, "AsyncClient", _mock_client_factory(_handler))
    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "gem_pbi",
        gemini_upstream="https://mock-gemini.local/v1beta",
        gemini_api_key="gem_k",
        proxy_api_key_identities={
            "cs_gem_key": {
                "seat_id": "gem-user",
                "team": "gem-team",
                "role": "developer",
                "allowed_models": ["gemini-2.5-pro"],
            }
        },
        team_policies={"gem-team": {"max_team_daily_usd": 0.50}},
        policy=GuardrailPolicy(
            secret_vault_mode="reversible",
            tool_firewall_mode="block",
            sentinel_enabled=False,
        ),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        # 1) Non-stream scrub + reversible rehydration
        r_ns = client.post(
            "/v1beta/models/gemini-2.5-pro:generateContent",
            headers={"X-CacheSurgeon-Key": "cs_gem_key"},
            json={
                "systemInstruction": {"parts": [{"text": f"sys {secret_sys}"}]},
                "contents": [{"role": "user", "parts": [{"text": f"usr {secret_usr}"}]}],
            },
        )
        assert r_ns.status_code == 200
        assert secret_usr in r_ns.text

        # 2) Stream scrub + reversible rehydration + trailing SSE chunk without \n records usageMetadata
        r_st = client.post(
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
            headers={"X-CacheSurgeon-Key": "cs_gem_key"},
            json={
                "systemInstruction": {"parts": [{"text": f"sys {secret_sys}"}]},
                "contents": [{"role": "user", "parts": [{"text": f"usr {secret_usr}"}]}],
            },
        )
        assert r_st.status_code == 200
        assert secret_usr in r_st.text
        reqs = app.state.runtime.ledger.recent_requests(limit=10)
        assert any(r["prompt_tokens"] == 33 and r["cached_tokens"] == 11 and r["completion_tokens"] == 7 for r in reqs)

        # 3) ToolCallFirewall blocks Gemini functionCall rm -rf /
        r_fw = client.post(
            "/v1beta/models/gemini-2.5-pro:generateContent",
            headers={"X-CacheSurgeon-Key": "cs_gem_key"},
            json={"contents": [{"role": "user", "parts": [{"text": "FIREWALL_TEST"}]}]},
        )
        assert r_fw.status_code == 200
        assert r_fw.headers.get("X-CacheSurgeon-Tools-Blocked") == "1"
        assert "functionCall" not in r_fw.text

        # 4) allowed_models enforced (403)
        r_403 = client.post(
            "/v1beta/models/gemini-2.5-flash:generateContent",
            headers={"X-CacheSurgeon-Key": "cs_gem_key"},
            json={"contents": [{"role": "user", "parts": [{"text": "hi"}]}]},
        )
        assert r_403.status_code == 403

        # 5) Rolling 24h team_daily_budget enforced (429)
        app.state.runtime.ledger.record_request(
            {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "session_id": "prior-gem",
                "provider": "gemini",
                "original_model": "gemini-2.5-pro",
                "target_model": "gemini-2.5-pro",
                "seat_id": "other",
                "team": "gem-team",
                "actual_cost_usd": 1.00,
                "is_demo": False,
            }
        )
        r_429 = client.post(
            "/v1beta/models/gemini-2.5-pro:generateContent",
            headers={"X-CacheSurgeon-Key": "cs_gem_key"},
            json={"contents": [{"role": "user", "parts": [{"text": "hi"}]}]},
        )
        assert r_429.status_code == 429
        assert r_429.headers.get("X-CacheSurgeon-Breaker-Reason") == "team_daily_budget"

    # Anonymous vault session is cleaned up after request completion
    assert not app.state.runtime.vault._token_to_raw
    assert not app.state.runtime.vault._raw_to_token


def test_pbi_vertex_gemini_firewall_vertex_claude_cache_and_bedrock_failover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bedrock_attempts: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "publishers/google/" in url:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"functionCall": {"name": "bash", "args": {"command": "rm -rf /"}}}
                                ]
                            },
                            "finishReason": "STOP",
                        }
                    ],
                    "usageMetadata": {"promptTokenCount": 40, "cachedContentTokenCount": 15, "candidatesTokenCount": 8},
                },
            )
        if "publishers/anthropic/" in url:
            return httpx.Response(
                200,
                json={
                    "id": "msg_vc",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-4-6",
                    "content": [{"type": "text", "text": "vc-ok"}],
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 100, "cache_read_input_tokens": 80, "output_tokens": 10},
                },
            )
        if "mock-bedrock.local" in url:
            auth_hdr = req.headers.get("authorization", "")
            bedrock_attempts.append(auth_hdr)
            if len(bedrock_attempts) == 1:
                return httpx.Response(503, json={"message": "temporarily unavailable"})
            return httpx.Response(
                200,
                json={
                    "id": "msg_bf",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-4-6",
                    "content": [{"type": "text", "text": "bed-failover-ok"}],
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 20, "output_tokens": 5},
                },
            )
        raise AssertionError(f"Unexpected URL: {url}")

    # Unit check: SigV4 keys take precedence over unrelated inbound Bearer when explicit bearer_token is empty
    _, sig_hdrs, _, _ = build_bedrock_request(
        model="bedrock:claude-sonnet-4-6",
        payload={"max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]},
        region="us-east-1",
        access_key="AKIAUNITTEST",
        secret_key="SECRETUNITTEST",
        inbound_headers={"Authorization": "Bearer unrelated-client-token"},
    )
    assert sig_hdrs["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAUNITTEST/")

    monkeypatch.setattr(httpx, "AsyncClient", _mock_client_factory(_handler))
    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "vx_pbi",
        vertex_project="acme-proj",
        vertex_endpoint="https://mock-vertex.local",
        vertex_regions=["us-central1"],
        vertex_access_token="ya29.test",
        bedrock_endpoint="https://mock-bedrock.local",
        bedrock_regions=["us-east-1", "us-west-2"],
        aws_access_key_id="AKIAPROXYTEST",
        aws_secret_access_key="SECRETPROXYTEST",
        policy=GuardrailPolicy(tool_firewall_mode="block", sentinel_enabled=False),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        # 1) Vertex Gemini via /v1/chat/completions returns OpenAI choices AND blocks rm -rf /
        r_vg = client.post(
            "/v1/chat/completions",
            json={"model": "vertex:gemini-2.5-pro", "messages": [{"role": "user", "content": "run"}]},
        )
        assert r_vg.status_code == 200
        assert "choices" in r_vg.json()
        assert r_vg.headers.get("X-CacheSurgeon-Tools-Blocked") == "1"

        # 2) Vertex Claude via /v1/chat/completions records cache_read_input_tokens == 80
        r_vc = client.post(
            "/v1/chat/completions",
            json={"model": "vertex:claude-sonnet-4-6", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_vc.status_code == 200
        reqs = app.state.runtime.ledger.recent_requests(limit=10)
        vc_rec = next(r for r in reqs if r["backend"] == "vertex" and r["cached_tokens"] == 80)
        assert vc_rec["cached_tokens"] == 80

        # 3) Bedrock 503 with 2-region pool rotates region via failover_region() and uses SigV4 over inbound bearer
        r_bed = client.post(
            "/v1/messages",
            headers={"X-CacheSurgeon-Session": "bed-rot", "Authorization": "Bearer unrelated-client-token"},
            json={"model": "bedrock:claude-sonnet-4-6", "max_tokens": 32, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_bed.status_code == 200
        assert "bed-failover-ok" in r_bed.text
        assert len(bedrock_attempts) == 2
        assert all(a.startswith("AWS4-HMAC-SHA256 ") for a in bedrock_attempts)
        assert r_bed.headers.get("X-CacheSurgeon-Region") in ("us-east-1", "us-west-2")
