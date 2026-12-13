"""Regressions for streaming HTTP 429/error relay, header propagation, non-buffering SSE, and stream close."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy
from cachesurgeon.proxy.server import create_app
from cachesurgeon.sentinel.verifier import verify_sentinel_receipt


class _ControlledAsyncByteStream(httpx.AsyncByteStream):
    """AsyncByteStream yielding scripted chunks, optionally pausing on an event, and tracking aclose()."""

    def __init__(
        self,
        chunks: list[bytes],
        *,
        gates: dict[int, asyncio.Event] | None = None,
        on_close: list[bool] | None = None,
    ) -> None:
        self._chunks = chunks
        self._gates = gates or {}
        self._on_close = on_close
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for idx, chunk in enumerate(self._chunks):
            yield chunk
            if idx in self._gates:
                await asyncio.wait_for(self._gates[idx].wait(), timeout=5.0)

    async def aclose(self) -> None:
        self.closed = True
        if self._on_close is not None:
            self._on_close.append(True)


@asynccontextmanager
async def _run_uvicorn_loopback(app, handler) -> AsyncIterator[str]:
    """Starts uvicorn on 127.0.0.1:0 in the active asyncio loop and injects MockTransport."""
    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    port = int(server.servers[0].sockets[0].getsockname()[1])
    app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await task


@pytest.mark.parametrize(
    "endpoint,payload",
    [
        (
            "/v1/chat/completions",
            {
                "model": "gpt-5.4-mini",
                "stream": True,
                "messages": [{"role": "user", "content": "hi"}],
            },
        ),
        (
            "/v1/messages",
            {
                "model": "claude-sonnet-4-6",
                "max_tokens": 64,
                "stream": True,
                "messages": [{"role": "user", "content": "hi"}],
            },
        ),
    ],
)
def test_streaming_429_preserves_status_headers_and_body(
    tmp_path: Path, endpoint: str, payload: dict
) -> None:
    error_body = json.dumps(
        {
            "type": "error",
            "error": {"type": "rate_limit_error", "message": "Rate limit exceeded"},
        }
    ).encode("utf-8")
    close_calls: list[bool] = []

    async def mock_handler(_request: httpx.Request) -> httpx.Response:
        stream = _ControlledAsyncByteStream([error_body], on_close=close_calls)
        return httpx.Response(
            status_code=429,
            headers={
                "Content-Type": "application/json",
                "Retry-After": "17",
                "x-ratelimit-remaining-requests": "0",
                "x-should-retry": "true",
                "request-id": "req_429_test",
                "anthropic-ratelimit-unified-status": "rejected",
            },
            stream=stream,
        )

    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        policy=GuardrailPolicy(cascade_mode="off"),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
        resp = client.post(endpoint, json=payload)

    assert resp.status_code == 429
    assert resp.headers.get("retry-after") == "17"
    assert resp.headers.get("x-ratelimit-remaining-requests") == "0"
    assert resp.headers.get("x-should-retry") == "true"
    assert resp.headers.get("request-id") == "req_429_test"
    assert resp.headers.get("anthropic-ratelimit-unified-status") == "rejected"
    assert resp.headers.get("content-type", "").startswith("application/json")
    assert resp.content == error_body
    assert close_calls == [True]


@pytest.mark.parametrize("status_code", [400, 401, 529])
@pytest.mark.parametrize(
    "endpoint,payload",
    [
        (
            "/v1/chat/completions",
            {"model": "gpt-5.4-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        ),
        (
            "/v1/messages",
            {"model": "claude-sonnet-4-6", "max_tokens": 32, "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        ),
    ],
)
def test_streaming_upstream_errors_relay_status_headers_and_body(
    tmp_path: Path, endpoint: str, payload: dict, status_code: int
) -> None:
    err_bytes = json.dumps(
        {
            "error": {
                "type": "invalid_request_error",
                "message": f"upstream error {status_code}: Extra inputs are not permitted",
            }
        }
    ).encode("utf-8")
    close_calls: list[bool] = []

    async def mock_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=status_code,
            headers={
                "Content-Type": "application/json",
                "x-should-retry": "false" if status_code in (400, 401) else "true",
                "request-id": f"req_err_{status_code}",
            },
            stream=_ControlledAsyncByteStream([err_bytes], on_close=close_calls),
        )

    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        policy=GuardrailPolicy(cascade_mode="off"),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
        resp = client.post(endpoint, json=payload)

    assert resp.status_code == status_code
    assert resp.headers.get("request-id") == f"req_err_{status_code}"
    assert resp.headers.get("content-type", "").startswith("application/json")
    assert resp.content == err_bytes
    assert close_calls == [True]


def test_incremental_non_buffering_sse_openai_and_anthropic_ping_thinking(tmp_path: Path) -> None:
    async def _run() -> None:
        # 1. OpenAI Chat Completions incremental SSE while upstream pauses after first delta
        oa_gate = asyncio.Event()
        oa_closed: list[bool] = []
        oa_chunk_1 = (
            'data: {"id":"chatcmpl-inc","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello "},"finish_reason":null}]}\n\n'
        ).encode("utf-8")
        oa_chunk_2 = (
            'data: {"id":"chatcmpl-inc","choices":[{"index":0,"delta":{"content":"world"},"finish_reason":"stop"}],'
            '"usage":{"prompt_tokens":20,"completion_tokens":2}}\n\n'
            "data: [DONE]\n\n"
        ).encode("utf-8")

        async def oa_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_ControlledAsyncByteStream(
                    [oa_chunk_1, oa_chunk_2],
                    gates={0: oa_gate},
                    on_close=oa_closed,
                ),
            )

        app = create_app(CacheSurgeonSettings(data_dir=tmp_path / "oa-data"))
        async with _run_uvicorn_loopback(app, oa_handler) as base_url:
            async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
                async with client.stream(
                    "POST",
                    "/v1/chat/completions",
                    json={"model": "gpt-5.4-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                ) as resp:
                    assert resp.status_code == 200
                    lines_iter = resp.aiter_lines()
                    received_before_release: list[str] = []
                    while True:
                        line = await asyncio.wait_for(anext(lines_iter), timeout=2.0)
                        received_before_release.append(line)
                        if '"Hello "' in line:
                            break
                    assert await asyncio.wait_for(anext(lines_iter), timeout=2.0) == ""
                    assert not oa_gate.is_set()
                    oa_gate.set()
                    async for line in lines_iter:
                        received_before_release.append(line)
                    assert any('"world"' in ln for ln in received_before_release)
                    assert oa_closed == [True]

        # 2. Anthropic Messages incremental SSE: message_start + ping + thinking + first text_delta before gate release
        ant_start_gate = asyncio.Event()
        ant_gate = asyncio.Event()
        ant_closed: list[bool] = []
        ant_start = (
            "event: message_start\n"
            'data: {"type":"message_start","message":{"id":"msg_inc","type":"message","role":"assistant","usage":{"input_tokens":50,"output_tokens":1}}}\n\n'
        ).encode("utf-8")
        ant_first_part = (
            "event: ping\n"
            'data: {"type":"ping"}\n\n'
            "event: content_block_start\n"
            'data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}\n\n'
            "event: content_block_delta\n"
            'data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"step 1"}}\n\n'
            "event: content_block_stop\n"
            'data: {"type":"content_block_stop","index":0}\n\n'
            "event: content_block_start\n"
            'data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}\n\n'
            "event: content_block_delta\n"
            'data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"First"}}\n\n'
        ).encode("utf-8")
        ant_second_part = (
            "event: content_block_delta\n"
            'data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":" Second"}}\n\n'
            "event: content_block_stop\n"
            'data: {"type":"content_block_stop","index":1}\n\n'
            "event: message_delta\n"
            'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":8}}\n\n'
            "event: message_stop\n"
            'data: {"type":"message_stop"}\n\n'
        ).encode("utf-8")

        async def ant_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_ControlledAsyncByteStream(
                    [ant_start, ant_first_part, ant_second_part],
                    gates={0: ant_start_gate, 1: ant_gate},
                    on_close=ant_closed,
                ),
            )

        app_ant = create_app(CacheSurgeonSettings(data_dir=tmp_path / "ant-data"))
        async with _run_uvicorn_loopback(app_ant, ant_handler) as base_url:
            async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
                async with client.stream(
                    "POST",
                    "/v1/messages",
                    json={"model": "claude-sonnet-4-6", "max_tokens": 64, "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                ) as resp:
                    assert resp.status_code == 200
                    lines_iter = resp.aiter_lines()
                    seen_lines: list[str] = []
                    assert await asyncio.wait_for(anext(lines_iter), timeout=2.0) == "event: message_start"
                    start_data = await asyncio.wait_for(anext(lines_iter), timeout=2.0)
                    assert json.loads(start_data.removeprefix("data: "))["type"] == "message_start"
                    assert await asyncio.wait_for(anext(lines_iter), timeout=2.0) == ""
                    ant_start_gate.set()
                    while True:
                        line = await asyncio.wait_for(anext(lines_iter), timeout=2.0)
                        seen_lines.append(line)
                        if '"First"' in line:
                            break
                    joined_early = "\n".join(seen_lines)
                    assert '"type":"ping"' in joined_early
                    assert '"thinking":"step 1"' in joined_early
                    assert '"text":"First"' in joined_early
                    assert not ant_gate.is_set()
                    ant_gate.set()
                    async for line in lines_iter:
                        seen_lines.append(line)
                    assert any('" Second"' in ln for ln in seen_lines)
                    assert ant_closed == [True]

    asyncio.run(_run())


def test_upstream_stream_closed_on_early_client_disconnect(tmp_path: Path) -> None:
    async def _run() -> None:
        closed: list[bool] = []
        hold = asyncio.Event()
        chunk_1 = (
            'data: {"id":"chatcmpl-disc","choices":[{"index":0,"delta":{"content":"part1"},"finish_reason":null}]}\n\n'
        ).encode("utf-8")
        chunk_2 = (
            'data: {"id":"chatcmpl-disc","choices":[{"index":0,"delta":{"content":"part2"},"finish_reason":"stop"}]}\n\n'
        ).encode("utf-8")

        async def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_ControlledAsyncByteStream(
                    [chunk_1, chunk_2],
                    gates={0: hold},
                    on_close=closed,
                ),
            )

        app = create_app(CacheSurgeonSettings(data_dir=tmp_path / "disc-data"))
        async with _run_uvicorn_loopback(app, handler) as base_url:
            async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
                async with client.stream(
                    "POST",
                    "/v1/chat/completions",
                    json={"model": "gpt-5.4-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                ) as resp:
                    assert resp.status_code == 200
                    async for line in resp.aiter_lines():
                        if '"part1"' in line:
                            break
            # Let server detect client socket close and cancel stream generator
            for _ in range(40):
                if closed:
                    break
                await asyncio.sleep(0.05)
            assert closed == [True]
        hold.set()

    asyncio.run(_run())


@pytest.mark.parametrize("disconnect", [False, True], ids=["complete", "close_after_completed"])
def test_responses_stream_persists_telemetry_and_receipt(tmp_path: Path, disconnect: bool) -> None:
    async def _run() -> None:
        canaries = ("AKIAIOSFODNN7EXAMPLE", "ghp_1234567890abcdefghijklmnopqrstuvwxyz", "sk-proj-" + "9" * 48)
        tool_output = "\n".join(f"canary_{i}={value}" for i, value in enumerate(canaries))
        observed_requests: list[bytes] = []
        upstream_closed: list[bool] = []
        hold = asyncio.Event()
        event = {
            "type": "response.completed",
            "response": {"id": "resp_canary", "status": "completed", "output": [],
                         "usage": {"input_tokens": 120, "output_tokens": 7}},
        }
        frame = f"event: response.completed\ndata: {json.dumps(event)}\n\n".encode()

        async def upstream(request: httpx.Request) -> httpx.Response:
            observed_requests.append(request.content)
            forwarded_output = json.loads(request.content)["input"][-1]["output"]
            assert all(secret not in forwarded_output for secret in canaries)
            for category in ("AWS_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_OR_STRIPE"):
                assert f"__CS_{category}_" in forwarded_output
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_ControlledAsyncByteStream(
                    [frame], gates={0: hold} if disconnect else {}, on_close=upstream_closed,
                ),
            )

        settings = CacheSurgeonSettings(data_dir=tmp_path / "responses-telemetry")
        app = create_app(settings)
        async with _run_uvicorn_loopback(app, upstream) as base_url:
            async with httpx.AsyncClient(base_url=base_url, timeout=3.0) as client:
                before = (await client.get("/api/metrics")).json()["summary"]
                async with client.stream(
                    "POST", "/v1/responses", headers={"X-CacheSurgeon-Session": "canary-telemetry"},
                    json={
                        "model": "gpt-5.4-mini", "stream": True,
                        "input": [
                            {"role": "user", "content": "Read the fixture."},
                            {"type": "function_call", "name": "read_file", "call_id": "call_read", "arguments": "{}"},
                            {"type": "function_call_output", "call_id": "call_read", "output": tool_output},
                        ],
                    },
                ) as response:
                    assert response.status_code == 200
                    assert response.headers["x-cachesurgeon-secrets-redacted"] == "3"
                    receipt = response.headers["x-cachesurgeon-sentinel-receipt"]
                    lines = response.aiter_lines()
                    assert await anext(lines) == "event: response.completed"
                    assert json.loads((await anext(lines)).removeprefix("data: ")) == event
                    assert await anext(lines) == ""
                    if disconnect:
                        assert not upstream_closed
                    else:
                        assert [line async for line in lines] == []

                async with asyncio.timeout(2.0):
                    while True:
                        metrics = (await client.get("/api/metrics")).json()["summary"]
                        if metrics["total_requests"] > before["total_requests"] and upstream_closed:
                            break
                        await asyncio.sleep(0.01)
                assert upstream_closed == [True]
                assert metrics["total_requests"] == before["total_requests"] + 1
                assert metrics["secrets_redacted"] == before["secrets_redacted"] + 3
                assert len(observed_requests) == 1

            with sqlite3.connect(settings.db_path) as conn:
                rows = conn.execute(
                    """SELECT sentinel_receipt, is_stream, secrets_redacted, prompt_tokens,
                              completion_tokens, responses_telemetry_json
                       FROM requests WHERE session_id = ?""",
                    ("canary-telemetry",),
                ).fetchall()
            [(stored_receipt, is_stream, redacted, prompt_tokens, completion_tokens, metadata)] = rows
            assert (stored_receipt, is_stream, redacted, prompt_tokens, completion_tokens) == (receipt, 1, 3, 120, 7)
            valid, claims = verify_sentinel_receipt(receipt, app.state.runtime.sentinel_verifier.public_key_b64)
            assert valid and claims["session_id"] == "canary-telemetry"
            telemetry = json.loads(metadata)
            assert telemetry["response_id"] == "resp_canary"
            assert telemetry["redaction_count"] == 3
            assert set(telemetry["rule_hits"]) == {"aws_access_key", "github_token", "openai_or_stripe_key"}
            assert telemetry["canonicalization_ms"] >= 0
            assert telemetry["scrub_ms"] >= 0
            assert telemetry["request_sha256"] == hashlib.sha256(observed_requests[0]).hexdigest()

    asyncio.run(_run())


@pytest.mark.parametrize("api_mode", ["chat", "anthropic"])
def test_non_responses_stream_persists_telemetry_spend_and_blocked_tool_on_disconnect(
    tmp_path: Path, api_mode: str
) -> None:
    """H4: Early client disconnect on Chat/Anthropic SSE streams must still record spend, row, and blocked-tool incidents."""

    async def _run() -> None:
        upstream_closed: list[bool] = []
        hold = asyncio.Event()
        if api_mode == "chat":
            endpoint = "/v1/chat/completions"
            req_body = {
                "model": "gpt-4.1",
                "stream": True,
                "messages": [{"role": "user", "content": "Clean up"}],
            }
            req_headers = {"X-CacheSurgeon-Session": "chat-disconnect-sess"}
            first_chunk = (
                'data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"tc1","type":"function","function":{"name":"run_shell","arguments":"{\\"cmd\\":\\"rm -rf /tmp/x\\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":1000,"completion_tokens":50}}\n\n'
            ).encode()
        else:
            endpoint = "/v1/messages"
            req_body = {
                "model": "claude-sonnet-4-6",
                "max_tokens": 128,
                "stream": True,
                "messages": [{"role": "user", "content": "Clean up"}],
            }
            req_headers = {"x-api-key": "test-key", "X-CacheSurgeon-Session": "anth-disconnect-sess"}
            first_chunk = (
                'event: message_start\ndata: {"type":"message_start","message":{"id":"m1","usage":{"input_tokens":1000,"cache_read_input_tokens":200}}}\n\n'
                'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu1","name":"run_shell","input":{"cmd":"rm -rf /tmp/x"}}}\n\n'
                'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
            ).encode()

        async def upstream(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_ControlledAsyncByteStream([first_chunk], gates={0: hold}, on_close=upstream_closed),
            )

        settings = CacheSurgeonSettings(
            data_dir=tmp_path / f"stream-{api_mode}",
            anthropic_upstream="http://mock.anthropic.local",
            openai_upstream="http://mock.openai.local",
        )
        app = create_app(settings)
        async with _run_uvicorn_loopback(app, upstream) as base_url:
            async with httpx.AsyncClient(base_url=base_url, timeout=3.0) as client:
                async with client.stream("POST", endpoint, headers=req_headers, json=req_body) as response:
                    assert response.status_code == 200
                    lines = response.aiter_lines()
                    first_line = await anext(lines)
                    assert first_line
                    # Disconnect immediately before upstream closes or [DONE] arrives

                async with asyncio.timeout(2.0):
                    while True:
                        snap = (await client.get("/api/metrics")).json()
                        if snap["summary"]["total_requests"] >= 1 and upstream_closed:
                            break
                        await asyncio.sleep(0.01)

                assert upstream_closed == [True]
                assert snap["summary"]["total_requests"] == 1
                assert snap["summary"]["tools_blocked"] >= 1
                assert snap["summary"]["total_actual_usd"] > 0
                assert any(inc["kind"] == "tool_call_blocked" for inc in snap["incidents"])
                session_key = req_headers["X-CacheSurgeon-Session"]
                assert app.state.runtime.breaker.get_spend(session_key) > 0

    asyncio.run(_run())
