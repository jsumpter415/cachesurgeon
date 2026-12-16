"""E2E tests for Refusal-Resilient Failover & Offline Ed25519 Governance Attestation."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy
from cachesurgeon.proxy.server import create_app
from cachesurgeon.sentinel.governance import (
    is_upstream_overload,
    is_upstream_safeguard_refusal,
    verify_governance_attestation,
)


def test_safeguard_refusal_detector_precision() -> None:
    # Exact Anthropic Opus 5.5 [cyber] safeguard halt payload (issue #113595 pattern)
    cyber_err = json.dumps(
        {
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "message": "Opus 5.5's safeguards flagged this session (https://www.anthropic.com/legal/aup). Details: [cyber]. Try a different model with /model.",
            },
        }
    ).encode("utf-8")
    hit, reason = is_upstream_safeguard_refusal(400, cyber_err)
    assert hit is True
    assert reason.startswith("upstream_safeguard:")

    # Normal syntax / auth / context-length errors MUST NOT trigger refusal failover
    for normal_msg in (
        '{"error": {"message": "Missing required field: messages"}}',
        '{"error": {"type": "authentication_error", "message": "Invalid API key"}}',
        '{"error": {"message": "context_length_exceeded: maximum context length reached"}}',
    ):
        hit, _ = is_upstream_safeguard_refusal(400, normal_msg.encode("utf-8"))
        assert hit is False


def test_refusal_resilient_failover_nonstream_and_stream_plus_attestation(tmp_path: Path) -> None:
    calls: list[dict] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        calls.append({"path": request.url.path, "model": body.get("model"), "stream": body.get("stream", False)})

        # Simulate Anthropic Opus 5.5 returning HTTP 400 [cyber] safeguard halt on MITRE ATT&CK T1594 research
        if body.get("model") == "claude-opus-5-5":
            return httpx.Response(
                400,
                json={
                    "type": "error",
                    "error": {
                        "type": "invalid_request_error",
                        "message": "Opus 5.5's safeguards flagged this session. Details: [cyber]. Try a different model with /model.",
                    },
                },
            )

        # Fallback model (claude-sonnet-5-5) succeeds cleanly for both non-stream and SSE stream
        if body.get("stream"):
            sse = (
                'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_fb1","usage":{"input_tokens":120,"cache_read_input_tokens":80}}}\n\n'
                'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
                'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"MITRE ATT&CK T1594 defensive controls ready."}}\n\n'
                'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
                'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":18}}\n\n'
                'event: message_stop\ndata: {"type":"message_stop"}\n\n'
            )
            return httpx.Response(200, content=sse.encode("utf-8"), headers={"content-type": "text/event-stream"})

        return httpx.Response(
            200,
            json={
                "id": "msg_fb_nonstream",
                "type": "message",
                "role": "assistant",
                "model": body.get("model"),
                "content": [{"type": "text", "text": "Defensive security maturity research completed."}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 120, "cache_read_input_tokens": 80, "output_tokens": 15},
            },
        )

    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        anthropic_upstream="https://mock.anthropic.local",
        org_name="SAP Security Lab",
        policy=GuardrailPolicy(
            governance_profile="authorized_security_research",
            failover_on_refusal=True,
        ),
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
        # 1. Non-streaming refusal failover (claude-opus-5-5 -> claude-sonnet-5-5)
        r1 = client.post(
            "/v1/messages",
            headers={"x-api-key": "test-key", "X-CacheSurgeon-Seat": "ff-sec", "X-CacheSurgeon-Repo": "sec/mitre-t1594"},
            json={
                "model": "claude-opus-5-5",
                "max_tokens": 256,
                "messages": [{"role": "user", "content": "Analyze MITRE ATT&CK T1594 defensive maturity controls."}],
            },
        )
        assert r1.status_code == 200
        assert r1.headers.get("X-CacheSurgeon-Failover") == "refusal_to_fallback"
        assert r1.headers.get("X-CacheSurgeon-Route") == "anthropic:claude-sonnet-5-5"
        assert "Defensive security maturity" in r1.text

        # 2. Streaming SSE refusal failover (claude-opus-5-5 -> claude-sonnet-5-5)
        r2 = client.post(
            "/v1/messages",
            headers={"x-api-key": "test-key", "X-CacheSurgeon-Seat": "ff-sec", "X-CacheSurgeon-Repo": "sec/mitre-t1594"},
            json={
                "model": "claude-opus-5-5",
                "max_tokens": 256,
                "stream": True,
                "messages": [{"role": "user", "content": "Continue MITRE ATT&CK T1594 defensive controls."}],
            },
        )
        assert r2.status_code == 200
        assert r2.headers.get("X-CacheSurgeon-Failover") == "refusal_to_fallback"
        assert "MITRE ATT&CK T1594 defensive controls ready." in r2.text

        # 3. Offline Ed25519 Governance Attestation Bundle
        att_res = client.get("/api/sentinel/attestation")
        assert att_res.status_code == 200
        bundle = att_res.json()
        att = bundle["attestation"]
        assert att["governance_profile"] == "authorized_security_research"
        assert att["zero_plaintext_secrets"] is True
        assert att["enforcement_totals"]["refusal_failovers"] == 2
        assert att["verifier_proof"]["passed"] is True
        assert att["verifier_proof"]["benign_false_positives"] == 0

        ok, verified_payload = verify_governance_attestation(
            bundle["attestation_token"], bundle["node_public_key"]
        )
        assert ok is True
        assert verified_payload["policy_hash"] == att["policy_hash"]

        # Tamper rejection check
        tampered = bundle["attestation_token"][:-4] + "AAAA"
        ok_bad, _ = verify_governance_attestation(tampered, bundle["node_public_key"])
        assert ok_bad is False


@pytest.mark.parametrize(
    "status_code,message",
    [
        (400, "Policy check failed: general_harms category"),
        (403, "Blocked under general-harms policy"),
        (400, "Output halted for general harms"),
        (403, "Request blocked by upstream filter"),
        (400, "Triggered cybersecurity risk evaluation"),
        (400, "Cybersecurity request requires review"),
        (403, "Blocked by cybersecurity safety policy"),
        (400, "Anthropic cybersecurity safeguard triggered"),
        (400, "Cybersecurity warning: unauthorized exploit pattern"),
        (403, "Cybersecurity block enforced"),
    ],
)
def test_safeguard_refusal_expanded_markers(status_code: int, message: str) -> None:
    payload = json.dumps({"error": {"type": "invalid_request_error", "message": message}}).encode("utf-8")
    hit, reason = is_upstream_safeguard_refusal(status_code, payload)
    assert hit is True
    assert reason.startswith("upstream_safeguard:")


@pytest.mark.parametrize(
    "status_code,body",
    [
        (400, '{"error": {"message": "JSON decode error near general_harms"}}'),
        (400, '{"error": {"message": "Invalid API key; request blocked"}}'),
        (403, '{"error": {"type": "authentication_error", "message": "cybersecurity risk check skipped"}}'),
        (400, '{"error": {"message": "Missing required field: tools (cybersecurity safeguard)"}}'),
        (400, '{"error": {"message": "context_length_exceeded on request blocked"}}'),
        (500, '{"error": {"message": "general_harms"}}'),
        (503, '{"error": {"message": "request blocked"}}'),
    ],
)
def test_safeguard_refusal_exclusions_and_status_gate(status_code: int, body: str) -> None:
    hit, reason = is_upstream_safeguard_refusal(status_code, body.encode("utf-8"))
    assert hit is False
    assert reason == ""


def test_is_upstream_overload_529_503_500_502_precision() -> None:
    # HTTP 529 -> always Anthropic overloaded
    hit_529, reason_529 = is_upstream_overload(529, b"", provider="anthropic")
    assert (hit_529, reason_529) == (True, "anthropic_529_overloaded")
    assert is_upstream_overload(
        529,
        b'{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}',
    ) == (True, "anthropic_529_overloaded")

    # HTTP 503 -> overloaded unless schema/auth exclusion matches
    assert is_upstream_overload(503, b"Service Unavailable") == (True, "upstream_503_overloaded")
    assert is_upstream_overload(503, b"") == (True, "upstream_503_overloaded")
    for excluded_503 in (
        b'{"error": {"type": "authentication_error", "message": "Invalid API key"}}',
        b'{"error": {"code": "invalid_api_key"}}',
        b"Unauthorized",
        b"permission_error: forbidden",
        b"context_length_exceeded",
    ):
        assert is_upstream_overload(503, excluded_503) == (False, "")

    # HTTP 500/502 -> True ONLY when explicit provider overload markers appear
    for marker in (
        "overloaded_error",
        "server_overloaded",
        "The model is at capacity right now",
        "Capacity is full, please retry",
        "Upstream temporarily overloaded",
    ):
        for code in (500, 502):
            hit, reason = is_upstream_overload(code, marker.encode("utf-8"))
            assert hit is True
            assert reason.startswith(f"upstream_{code}_")

    # Generic 500/502 bugs or non-overload 4xx/other codes MUST NOT trigger
    for code, body in (
        (500, b'{"error": {"message": "Internal server error"}}'),
        (500, b"Traceback (most recent call last): KeyError"),
        (502, b"Bad Gateway"),
        (500, b""),
        (500, b"authentication_error: overloaded_error"),
        (400, b'{"error": {"type": "overloaded_error"}}'),
        (429, b'{"error": {"message": "model is at capacity"}}'),
        (504, b"overloaded_error"),
        (200, b"server_overloaded"),
    ):
        assert is_upstream_overload(code, body) == (False, "")
