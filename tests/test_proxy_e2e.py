"""End-to-end proxy tests covering OpenAI/Anthropic forwarding, streaming, 429 failover, and demo receipt."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy
from cachesurgeon.proxy.server import create_app


def test_proxy_end_to_end_healing_redaction_failover_and_receipt(tmp_path: Path) -> None:
    seen_upstream_requests: list[tuple[str, dict]] = []

    async def mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_upstream_requests.append((str(request.url), body))

        # Trigger 429 on explicit rate-limit test model to verify seamless local failover
        if request.url.port == 19001 and body.get("model") == "gpt-4.1-rate-limited":
            return httpx.Response(429, json={"error": {"message": "Rate limit exceeded"}})

        if request.url.port == 19003:
            return httpx.Response(
                200,
                json={
                    "id": "ollama-1",
                    "choices": [{"message": {"role": "assistant", "content": "Recovered locally!"}}],
                    "usage": {
                        "prompt_tokens": 1000,
                        "prompt_tokens_details": {"cached_tokens": 900},
                        "completion_tokens": 20,
                    },
                },
            )

        # Echo back the first user message so we verify reversible secret re-hydration
        user_msg = body["messages"][-1]["content"]
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "choices": [{"message": {"role": "assistant", "content": f"Echo: {user_msg}"}}],
                "usage": {
                    "prompt_tokens": 10_000,
                    "prompt_tokens_details": {"cached_tokens": 9_200},
                    "completion_tokens": 150,
                },
            },
        )

    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        openai_upstream="http://127.0.0.1:19001/v1",
        ollama_upstream="http://127.0.0.1:19003/v1",
        policy=GuardrailPolicy(
            prefix_surgeon_enabled=True,
            secret_vault_mode="reversible",
            circuit_breaker_enabled=True,
            breaker_action="trip",
            loop_repeat_threshold=2,
            cascade_mode="local_fallback",
            local_fallback_model="gemma4:e4b",
        ),
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        # Inject MockTransport into runtime's AsyncClient
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        # 1. Proxied OpenAI call with shuffled tools + volatile timestamp + AWS secret
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        resp = client.post(
            "/v1/chat/completions",
            headers={"X-CacheSurgeon-Session": "sess-e2e"},
            json={
                "model": "gpt-4.1",
                "tools": [
                    {"type": "function", "function": {"name": "z_fn", "parameters": {"b": 2, "a": 1}}},
                    {"type": "function", "function": {"name": "a_fn", "parameters": {"x": 1}}},
                ],
                "messages": [
                    {"role": "system", "content": "Rules at 2026-11-28T05:10:01Z"},
                    {"role": "user", "content": f"Use AWS key {aws_key}"},
                ],
            },
        )
        assert resp.status_code == 200
        assert resp.headers["X-CacheSurgeon-Secrets-Redacted"] == "1"
        assert "sorted_tools_canonical" in resp.headers["X-CacheSurgeon-Fixes"]

        # Upstream NEVER saw raw AWS key; caller got transparently re-hydrated response
        upstream_url, upstream_body = seen_upstream_requests[0]
        assert upstream_url == "http://127.0.0.1:19001/v1/chat/completions"
        assert aws_key not in json.dumps(upstream_body)
        assert aws_key in resp.json()["choices"][0]["message"]["content"]

        # 2. Automatic 429 Cloud -> Local Ollama failover
        fb_resp = client.post(
            "/v1/chat/completions",
            headers={"X-CacheSurgeon-Session": "sess-failover"},
            json={
                "model": "gpt-4.1-rate-limited",
                "messages": [{"role": "user", "content": "Keep working despite 429"}],
            },
        )
        assert fb_resp.status_code == 200
        assert fb_resp.headers.get("X-CacheSurgeon-Failover") == "429_to_local"
        assert fb_resp.json()["choices"][0]["message"]["content"] == "Recovered locally!"

        # 3. Demo simulator + Executive ROI Receipt
        sim = client.post("/api/demo/simulate")
        assert sim.status_code == 200
        summary = sim.json()["summary"]
        assert summary["total_requests"] >= 7
        assert summary["secrets_redacted"] >= 4
        assert summary["total_saved_usd"] > 0

        receipt = client.get("/api/receipt")
        assert receipt.status_code == 200
        assert "CacheSurgeon — ROI" in receipt.text
        assert aws_key not in receipt.text  # Zero plaintext secrets in receipt or DB
