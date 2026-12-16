import json

import httpx
import pytest
from fastapi.testclient import TestClient

from cachesurgeon import cli
from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy
from cachesurgeon.proxy.server import create_app
from cachesurgeon.sentinel.verifier import verify_sentinel_receipt


@pytest.mark.parametrize("case,stream,status,outcome,prior", [
    ("validation", False, 400, "http_error", None),
    ("validation", True, 400, "http_error", False),
    ("text", True, 429, "http_error", False),
    ("refused", False, 200, "refusal", None),
    ("refused", True, 200, "refusal", True),
    ("interrupted", True, 200, "stream_error", True),
    ("normal", True, 200, None, None),
    ("normal", False, 200, None, None),
])
def test_anthropic_event_export(tmp_path, capsys, case, stream, status, outcome, prior):
    settings = CacheSurgeonSettings(
        data_dir=tmp_path, anthropic_upstream="http://127.0.0.1:19002",
        policy=GuardrailPolicy(prefix_surgeon_enabled=False, cascade_mode="off"),
    )
    private = "private-research-marker"
    request_id = "req_sample42"
    result = {"type": "message", "id": "msg_sample42", "content": [],
              "stop_reason": "refusal" if case == "refused" else "end_turn"}
    err = {"type": "error", "error": {"type": "invalid_request_error", "message": private}}
    calls = []
    def upstream(request):
        assert request.url.host == "127.0.0.1"
        calls.append(json.loads(request.content))
        headers = {"request-id": request_id}
        if case == "text":
            return httpx.Response(status, text=private, headers=headers)
        if status >= 400:
            return httpx.Response(status, json=err, headers=headers)
        if not stream:
            return httpx.Response(status, json=result, headers=headers)
        events = [{"type": "message_start", "message": {"id": result["id"]}},
                  {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": private}},
                  err if case == "interrupted" else {"type": "message_delta", "delta": {"stop_reason": result["stop_reason"]}}]
        frames = "".join(f"event: {ev['type']}\ndata: {json.dumps(ev)}\n\n" for ev in events)
        return httpx.Response(status, text=frames, headers={**headers, "content-type": "text/event-stream"})

    app = create_app(settings)
    body = {"model": "claude-opus-5-5", "max_tokens": 32, "stream": stream,
            "messages": [{"role": "user", "content": private + (" person@example.com" if stream else "")}]}
    headers = {"x-api-key": "dummy-credential", "x-session-id": "private-session"}
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
        response = client.post("/v1/messages", headers=headers, json=body)
        assert response.status_code == status and len(calls) == 1
        if status >= 400:
            assert private in response.text
        if case == "refused":
            assert "refusal" in response.text
    command = ["--data-dir", str(tmp_path), "sentinel", "provider-event", "--request-id", request_id]
    if outcome is None:
        assert cli.main(command) == 1
        return
    assert cli.main(command) == 0
    text = capsys.readouterr().out
    for forbidden in (private, "person@example.com", "private-session", "dummy-credential"):
        assert forbidden not in text
    record = json.loads(text)
    valid, claims = verify_sentinel_receipt(record["receipt"], app.state.runtime.sentinel_verifier.public_key_b64)
    assert valid and claims == record["claims"]
    assert claims["outcome"] == outcome and claims["http_status"] == status
    assert claims["prior_content_delta_observed"] is prior
    assert claims["request_json_changed"] == (body != calls[0]) == stream
    assert claims["provider_request_id"] == request_id
    assert claims["requested_model"] == body["model"]
    assert claims["provider_message_id"] == ("msg_sample42" if status == 200 else None)
    assert claims["error_type"] == ("invalid_request_error" if case in ("validation", "interrupted") else None)


def test_export_missing_event_does_not_initialize_state(tmp_path, capsys):
    data = tmp_path / "absent"
    assert cli.main(["--data-dir", str(data), "sentinel", "provider-event"]) == 1
    assert not data.exists()
    assert capsys.readouterr().out == ""


def test_freeform_error_fields_do_not_enter_receipt(tmp_path):
    settings = CacheSurgeonSettings(data_dir=tmp_path, anthropic_upstream="http://127.0.0.1:19002")
    app = create_app(settings)
    private = "private details intentionally included in upstream metadata"
    with TestClient(app) as client:
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(
            lambda request: httpx.Response(400, headers={"request-id": private}, json={
                "type": "error", "error": {"type": private, "message": "safeguard " + private},
            })
        ))
        response = client.post("/v1/messages", json={"model": private, "messages": [], "max_tokens": 8})
        assert response.status_code == 400
    report = app.state.runtime.ledger.latest_provider_event(settings.db_path)
    assert private not in json.dumps(report)
    assert report["claims"]["outcome"] == "http_error"
    for field in ("provider_request_id", "error_type", "requested_model"):
        assert report["claims"][field] is None


@pytest.mark.parametrize(
    "model_id",
    [
        "claude-fable-5-2",
        "claude-opus-5-5",
        "claude-3-5-sonnet",
        "claude-3-7-sonnet",
        "claude-3-5-haiku",
        "claude-3-5-sonnet-20241022",
    ],
)
def test_provider_event_matches_bundled_and_legacy_claude_models_and_leaf_data_dir(
    tmp_path, capsys, model_id
):
    from cachesurgeon.sentinel.provider_event import AnthropicEventObserver
    from cachesurgeon.sentinel.verifier import SentinelVerifier
    from cachesurgeon.storage.ledger import TelemetryLedger

    ledger = TelemetryLedger(tmp_path / "cachesurgeon.db")
    verifier = SentinelVerifier(data_dir=tmp_path, ledger=ledger)
    body = json.dumps({"model": model_id, "messages": []}).encode("utf-8")
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages", content=body)
    resp = httpx.Response(
        429,
        headers={"request-id": "req_model_check"},
        json={"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}},
        request=req,
    )
    observer = AnthropicEventObserver(verifier=verifier, session_id="s-m", original_body=body, streamed=False)
    observer.observe_http_error(resp)

    assert cli.main(["sentinel", "provider-event", "--data-dir", str(tmp_path), "--request-id", "req_model_check"]) == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported["claims"]["requested_model"] == model_id
    assert exported["claims"]["request_json_changed"] is False


def test_provider_event_handles_malformed_request_json_gracefully(tmp_path):
    from cachesurgeon.sentinel.provider_event import AnthropicEventObserver
    from cachesurgeon.sentinel.verifier import SentinelVerifier
    from cachesurgeon.storage.ledger import TelemetryLedger

    ledger = TelemetryLedger(tmp_path / "cachesurgeon.db")
    verifier = SentinelVerifier(data_dir=tmp_path, ledger=ledger)
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages", content=b"{bad-json")
    resp = httpx.Response(
        400,
        headers={"request-id": "req_malformed"},
        json={"type": "error", "error": {"type": "invalid_request_error", "message": "bad"}},
        request=req,
    )
    observer = AnthropicEventObserver(verifier=verifier, session_id="s-bad", original_body=b"{also-bad", streamed=False)
    observer.observe_http_error(resp)

    latest = ledger.latest_provider_event(tmp_path / "cachesurgeon.db", "req_malformed")
    assert latest is not None
    assert latest["claims"]["outcome"] == "http_error"
    assert latest["claims"]["requested_model"] is None
    assert latest["claims"]["request_json_changed"] is None
