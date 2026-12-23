"""Comprehensive tests for CacheSurgeon v0.5.0 Telemetry (OTLP/SIEM), OIDC/JWT & RBAC, and FinOps Chargeback.

Covers:
- OTLP/HTTP JSON (/v1/traces & /v1/logs) and signed SIEM webhooks (generic, splunk, datadog,
  sentinel) with HMAC verification + replay rejection, zero raw secret leakage, and mandatory
  inclusion of tool_result_tokens_saved, schema_tokens_saved, rolling_seat_spend_usd,
  policy_hash, custom_policy_hash
- Fail-open isolation: dead/500/timeout OTLP & SIEM endpoints never block or fail proxied LLM
  requests, and queue overflow drops cleanly (dropped_count / failed_count)
- OIDC/JWT & RBAC: real RS256 and EdDSA JWKS verification, anti-spoofing of
  X-CacheSurgeon-Seat/Team/Role headers, rejection of expired/bad-sig/alg:none/wrong-iss/wrong-aud,
  unknown kid one-shot JWKS refresh, mapped proxy API keys, per-team policy profile binding
  (read_only_mode, allowed_models 403), rolling 24h team_daily_budget HTTP 429, RBAC
  (finops_admin -> 200 on /api/finops/export & /api/metrics, 403 on /api/policies), and
  custom_policy_hash remaining read-only on POST /api/policies
- FinOps Chargeback: cachesurgeon finops export --format json|csv --days 30, GET /api/finops/export,
  all 5 breakdowns, CSV formula-injection neutralization (=, +, -, @), context tokens saved,
  blocked_loop_saved_usd, and live rolling_24h_spend_usd matching rolling_seat_spend()
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives import hashes
from fastapi.testclient import TestClient

from cachesurgeon.cli import main as cli_main
from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy
from cachesurgeon.proxy.auth import IdentityResolver, JWTVerificationError, verify_jwt
from cachesurgeon.proxy.server import create_app
from cachesurgeon.storage.ledger import TelemetryLedger, finops_chargeback_csv
from cachesurgeon.telemetry.exporter import (
    EnterpriseTelemetryExporter,
    format_siem_payload,
    sign_siem_payload,
    verify_siem_signature,
)

_REAL_ASYNC_CLIENT = httpx.AsyncClient


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64url(val: int) -> str:
    length = (val.bit_length() + 7) // 8
    return _b64url(val.to_bytes(length, "big"))


def _make_rsa_keypair(kid: str = "rsa-1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": _int_b64url(pub.n), "e": _int_b64url(pub.e)}
    return priv, jwk


def _make_ed25519_keypair(kid: str = "ed-1"):
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes_raw()
    jwk = {"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig", "alg": "EdDSA", "x": _b64url(pub_bytes)}
    return priv, jwk


def _sign_jwt(claims: dict[str, Any], priv: Any, *, alg: str, kid: str) -> str:
    header = {"typ": "JWT", "alg": alg, "kid": kid}
    signing_input = f"{_b64url(json.dumps(header, separators=(',', ':')).encode())}.{_b64url(json.dumps(claims, separators=(',', ':')).encode())}".encode("ascii")
    if alg == "RS256":
        sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "EdDSA":
        sig = priv.sign(signing_input)
    else:
        raise ValueError(alg)
    return f"{signing_input.decode('ascii')}.{_b64url(sig)}"


def _anthropic_ok(model: str = "claude-sonnet-5-6", text: str = "ok") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "id": "msg_ok",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 100, "cache_read_input_tokens": 40, "output_tokens": 15},
        },
    )


# ---------------------------------------------------------------------------
# OTLP / SIEM Exporter, Signatures, Scrubbing & Fail-Open Isolation
# ---------------------------------------------------------------------------


def test_siem_hmac_signing_replay_and_formats() -> None:
    body = b'{"event":"tool_call_blocked"}'
    secret = "whsec_test_12345"
    now = 1_700_000_000
    ts_str, sig = sign_siem_payload(body, secret, timestamp=now)
    assert verify_siem_signature(body, secret, sig, max_age_seconds=300, now_ts=now + 10)
    assert not verify_siem_signature(body, "wrong-secret", sig, max_age_seconds=300, now_ts=now + 10)
    assert not verify_siem_signature(body, secret, sig, max_age_seconds=60, now_ts=now + 120)
    assert not verify_siem_signature(b'{"tampered":true}', secret, sig, max_age_seconds=300, now_ts=now + 10)
    assert ts_str == str(now)

    event = {"event_type": "tool_call_blocked", "session_id": "s1", "severity": "critical"}
    for fmt in ("generic", "splunk", "datadog", "sentinel"):
        formatted = format_siem_payload(event, fmt)
        assert isinstance(formatted, dict) and formatted


def test_otlp_and_siem_payloads_scrub_secrets_and_include_required_fields() -> None:
    captured: list[tuple[str, dict[str, str], dict[str, Any]]] = []
    raw_secret = "sk-ant-api03-WIRELEAKSECRET12345678901234567890"

    def _handler(req: httpx.Request) -> httpx.Response:
        captured.append((str(req.url), dict(req.headers), json.loads(req.content.decode("utf-8"))))
        return httpx.Response(200, json={"ok": True})

    async def _run() -> None:
        client = _REAL_ASYNC_CLIENT(transport=httpx.MockTransport(_handler))
        exp = EnterpriseTelemetryExporter(
            otlp_endpoint="https://otel.local",
            otlp_headers={"x-api-key": "otel-k"},
            siem_webhook_url="https://siem.local/hook",
            siem_webhook_secret="siem-hmac-secret",
            siem_format="generic",
            client=client,
        )
        await exp.start()
        exp.emit_request_telemetry(
            session_id="s1",
            model="claude-sonnet-5-6",
            backend="anthropic",
            region="us-east-1",
            prompt_tokens=200,
            cached_tokens=100,
            completion_tokens=20,
            actual_cost_usd=0.001,
            saved_usd=0.002,
            tool_result_tokens_saved=350,
            schema_tokens_saved=120,
            rolling_seat_spend_usd=0.75,
            policy_hash="ph_abc123",
            custom_policy_hash="cph_xyz789",
            team="platform",
            seat_id="alice",
        )
        exp.emit_security_event(
            event_type="tool_call_blocked",
            session_id="s1",
            severity="critical",
            summary=f"Blocked call containing {raw_secret}",
            details={"cmd": f"curl -H 'Key: {raw_secret}'"},
            policy_hash="ph_abc123",
            custom_policy_hash="cph_xyz789",
        )
        await asyncio.sleep(0.15)
        await exp.close()
        await client.aclose()
        assert exp.exported_count >= 2
        assert exp.failed_count == 0

    asyncio.run(_run())

    urls = [u for u, _, _ in captured]
    assert any(u.endswith("/v1/traces") for u in urls)
    assert any(u.endswith("/v1/logs") for u in urls)
    assert any("siem.local/hook" in u for u in urls)

    # Zero raw secret leakage anywhere on wire
    wire_text = json.dumps([body for _, _, body in captured])
    assert raw_secret not in wire_text

    # Mandatory FinOps/governance fields present
    for field in (
        "tool_result_tokens_saved",
        "schema_tokens_saved",
        "rolling_seat_spend_usd",
        "policy_hash",
        "custom_policy_hash",
    ):
        assert field in wire_text

    # SIEM webhook carried valid HMAC signature
    siem_entry = next(entry for entry in captured if "siem.local/hook" in entry[0])
    sig_hdr = next(v for k, v in siem_entry[1].items() if k.lower() == "x-cachesurgeon-signature")
    assert sig_hdr.startswith("t=") and ",v1=" in sig_hdr


def test_telemetry_fail_open_on_500_timeout_and_queue_overflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _handler(req: httpx.Request) -> httpx.Response:
        if "otel-dead.local" in str(req.url):
            return httpx.Response(500, text="collector down")
        if "siem-dead.local" in str(req.url):
            raise httpx.ConnectTimeout("timed out")
        return _anthropic_ok()

    monkeypatch.setattr(httpx, "AsyncClient", lambda **_kw: _REAL_ASYNC_CLIENT(transport=httpx.MockTransport(_handler)))
    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        anthropic_upstream="https://mock.anthropic.local",
        otlp_endpoint="https://otel-dead.local",
        siem_webhook_url="https://siem-dead.local/hook",
        policy=GuardrailPolicy(sentinel_enabled=False),
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        r = client.post(
            "/v1/messages",
            json={"model": "claude-sonnet-5-6", "max_tokens": 32, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r.status_code == 200
        time.sleep(0.15)
        assert app.state.runtime.telemetry.failed_count >= 1

    # Queue-full overflow drops cleanly
    async def _overflow() -> None:
        exp = EnterpriseTelemetryExporter(otlp_endpoint="https://otel-dead.local", max_queue_size=2)
        for i in range(10):
            exp.emit_security_event(event_type="tool_call_blocked", session_id=f"s{i}", severity="low", summary="x")
        assert exp.dropped_count >= 7

    asyncio.run(_overflow())


# ---------------------------------------------------------------------------
# OIDC / JWT (RS256 & EdDSA), JWKS Refresh, Anti-Spoofing, Team Budget & RBAC
# ---------------------------------------------------------------------------


def test_jwt_rs256_eddsa_attack_rejections_and_jwks_refresh() -> None:
    now = time.time()
    rsa_priv, rsa_jwk = _make_rsa_keypair("rsa-k1")
    ed_priv, ed_jwk = _make_ed25519_keypair("ed-k1")
    base_claims = {"sub": "u1", "email": "alice@acme.test", "team": "platform", "role": "engineer", "iss": "https://idp.acme.test", "aud": "cachesurgeon", "exp": now + 300}

    # Valid RS256 & EdDSA
    tok_rsa = _sign_jwt(base_claims, rsa_priv, alg="RS256", kid="rsa-k1")
    tok_ed = _sign_jwt(base_claims, ed_priv, alg="EdDSA", kid="ed-k1")
    assert verify_jwt(tok_rsa, jwks=[rsa_jwk], issuer="https://idp.acme.test", audience="cachesurgeon")["sub"] == "u1"
    assert verify_jwt(tok_ed, jwks=[ed_jwk], issuer="https://idp.acme.test", audience="cachesurgeon")["sub"] == "u1"

    # Rejections: expired, bad sig, alg:none, wrong iss, wrong aud
    exp_tok = _sign_jwt({**base_claims, "exp": now - 600}, rsa_priv, alg="RS256", kid="rsa-k1")
    with pytest.raises(JWTVerificationError):
        verify_jwt(exp_tok, jwks=[rsa_jwk], issuer="https://idp.acme.test", audience="cachesurgeon")

    other_priv, _ = _make_rsa_keypair("rsa-k1")
    bad_sig_tok = _sign_jwt(base_claims, other_priv, alg="RS256", kid="rsa-k1")
    with pytest.raises(JWTVerificationError):
        verify_jwt(bad_sig_tok, jwks=[rsa_jwk], issuer="https://idp.acme.test", audience="cachesurgeon")

    alg_none = f"{_b64url(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{_b64url(json.dumps(base_claims).encode())}."
    with pytest.raises(JWTVerificationError):
        verify_jwt(alg_none, jwks=[rsa_jwk], issuer="https://idp.acme.test", audience="cachesurgeon")

    with pytest.raises(JWTVerificationError):
        verify_jwt(tok_rsa, jwks=[rsa_jwk], issuer="https://wrong-iss.test", audience="cachesurgeon")

    with pytest.raises(JWTVerificationError):
        verify_jwt(tok_rsa, jwks=[rsa_jwk], issuer="https://idp.acme.test", audience="wrong-aud")

    # Unknown kid triggers one-shot JWKS refresh
    new_priv, new_jwk = _make_ed25519_keypair("ed-k2")
    fetch_count = 0

    def _jwks_handler(_req: httpx.Request) -> httpx.Response:
        nonlocal fetch_count
        fetch_count += 1
        keys = [ed_jwk] if fetch_count == 1 else [ed_jwk, new_jwk]
        return httpx.Response(200, json={"keys": keys})

    async def _run_refresh() -> None:
        client = _REAL_ASYNC_CLIENT(transport=httpx.MockTransport(_jwks_handler))
        resolver = IdentityResolver(
            oidc_issuer="https://idp.acme.test",
            oidc_audience="cachesurgeon",
            oidc_jwks_url="https://idp.acme.test/.well-known/jwks.json",
            client=client,
        )
        p1 = await resolver.resolve({"Authorization": f"Bearer {tok_ed}"})
        assert p1 is not None and fetch_count == 1
        tok_new = _sign_jwt(base_claims, new_priv, alg="EdDSA", kid="ed-k2")
        p2 = await resolver.resolve({"Authorization": f"Bearer {tok_new}"})
        assert p2 is not None and fetch_count == 2
        await client.aclose()

    asyncio.run(_run_refresh())


def test_proxy_oidc_antispoofing_rbac_team_policy_and_team_daily_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = time.time()
    ed_priv, ed_jwk = _make_ed25519_keypair("ed-live")
    jwks_json = json.dumps({"keys": [ed_jwk]})

    def _upstream(_req: httpx.Request) -> httpx.Response:
        return _anthropic_ok()

    monkeypatch.setattr(httpx, "AsyncClient", lambda **_kw: _REAL_ASYNC_CLIENT(transport=httpx.MockTransport(_upstream)))
    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        anthropic_upstream="https://mock.anthropic.local",
        oidc_issuer="https://idp.acme.test",
        oidc_audience="cachesurgeon",
        oidc_jwks_json=jwks_json,
        oidc_required=True,
        proxy_api_key_identities={
            "cs_key_alice": {"seat_id": "alice", "team": "alpha", "role": "developer", "allowed_models": ["claude-sonnet-5-6"]},
        },
        team_policies={
            "alpha": {"max_team_daily_usd": 0.50, "allowed_models": ["claude-sonnet-5-6"]},
        },
        policy=GuardrailPolicy(sentinel_enabled=False),
    )
    app = create_app(settings=settings)

    def _tok(email: str, team: str, role: str) -> str:
        return _sign_jwt(
            {"sub": email, "email": email, "team": team, "role": role, "iss": "https://idp.acme.test", "aud": "cachesurgeon", "exp": now + 600},
            ed_priv,
            alg="EdDSA",
            kid="ed-live",
        )

    dev_tok = _tok("dev@acme.test", "alpha", "developer")
    finops_tok = _tok("fin@acme.test", "finance", "finops_admin")
    admin_tok = _tok("adm@acme.test", "sec", "admin")

    with TestClient(app) as client:
        # Unauthenticated rejected when oidc_required=True
        assert client.post("/v1/messages", json={"model": "claude-sonnet-5-6", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]}).status_code == 401

        # Anti-spoofing: spoofed X-CacheSurgeon-Seat/Team/Role headers strictly ignored
        r_dev = client.post(
            "/v1/messages",
            headers={
                "Authorization": f"Bearer {dev_tok}",
                "X-CacheSurgeon-Seat": "spoofed-ceo",
                "X-CacheSurgeon-Team": "spoofed-exec",
                "X-CacheSurgeon-Role": "admin",
            },
            json={"model": "claude-sonnet-5-6", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_dev.status_code == 200
        last = app.state.runtime.ledger.recent_requests(limit=1)[0]
        assert last["seat_id"] == "dev@acme.test"
        assert last["team"] == "alpha"
        assert last["principal_role"] == "developer"
        assert last["identity_verified"] is True

        # allowed_models restriction -> 403
        r_forbidden_model = client.post(
            "/v1/messages",
            headers={"Authorization": f"Bearer {dev_tok}"},
            json={"model": "claude-opus-5-6", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_forbidden_model.status_code == 403

        # Mapped proxy API key identity also works (X-CacheSurgeon-Key)
        r_map = client.post(
            "/v1/messages",
            headers={"X-CacheSurgeon-Key": "cs_key_alice"},
            json={"model": "claude-sonnet-5-6", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_map.status_code == 200

        # RBAC: finops_admin can read /api/finops/export & /api/metrics, gets 403 on /api/policies
        assert client.get("/api/finops/export", headers={"Authorization": f"Bearer {finops_tok}"}).status_code == 200
        assert client.get("/api/metrics", headers={"Authorization": f"Bearer {finops_tok}"}).status_code == 200
        assert client.post("/api/policies", headers={"Authorization": f"Bearer {finops_tok}"}, json={"redact_pii": False}).status_code == 403

        # Admin can update /api/policies, but custom_policy_hash remains read-only
        r_adm_pol = client.post(
            "/api/policies",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"custom_policy_hash": "spoofed_hash"},
        )
        assert r_adm_pol.status_code == 200
        assert "custom_policy_hash" in r_adm_pol.json().get("ignored_policy_keys", [])

        # Seed team spend exceeding max_team_daily_usd=0.50 -> HTTP 429 team_daily_budget
        app.state.runtime.ledger.record_request(
            {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "session_id": "prior-team-s",
                "provider": "anthropic",
                "original_model": "claude-opus-5-6",
                "target_model": "claude-opus-5-6",
                "seat_id": "other@acme.test",
                "team": "alpha",
                "actual_cost_usd": 0.75,
                "is_demo": False,
            }
        )
        r_team_cap = client.post(
            "/v1/messages",
            headers={"Authorization": f"Bearer {dev_tok}"},
            json={"model": "claude-sonnet-5-6", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_team_cap.status_code == 429
        assert r_team_cap.headers.get("X-CacheSurgeon-Breaker-Reason") == "team_daily_budget"
        assert r_team_cap.json()["error"]["trip_reason"] == "team_daily_budget"


# ---------------------------------------------------------------------------
# FinOps Chargeback (SQLite, API, CLI & CSV Formula Injection Protection)
# ---------------------------------------------------------------------------


def test_finops_chargeback_api_cli_and_csv_formula_neutralization(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_dir = tmp_path / "finops_data"
    ledger = TelemetryLedger(data_dir / "cachesurgeon.db")
    now_iso = datetime.now(timezone.utc).isoformat()
    ledger.record_request(
        {
            "created_at": now_iso,
            "session_id": "fin-s1",
            "provider": "anthropic",
            "original_model": "claude-sonnet-5-6",
            "target_model": "claude-sonnet-5-6",
            "seat_id": "=cmd|'/C calc'!A0",
            "team": "+evil-team",
            "repo": "@repo-x",
            "prompt_tokens": 1000,
            "cached_tokens": 600,
            "raw_cost_usd": 1.00,
            "actual_cost_usd": 0.40,
            "saved_cost_usd": 0.60,
            "loop_saved_usd": 0.25,
            "tool_result_tokens_saved": 200,
            "schema_tokens_saved": 80,
            "tools_blocked": 1,
            "breaker_action": "trip",
            "is_demo": False,
        }
    )

    report = ledger.finops_chargeback(days=30)
    assert report["totals"]["total_tool_result_tokens_saved"] == 200
    assert report["totals"]["total_schema_tokens_saved"] == 80
    assert report["totals"]["total_blocked_loop_saved_usd"] == pytest.approx(0.25)
    for key in ("by_team", "by_seat", "by_repo", "by_model", "by_session"):
        assert len(report[key]) == 1

    # Live rolling_24h_spend_usd matches rolling_seat_spend()
    seat_row = report["by_seat"][0]
    assert seat_row["rolling_24h_spend_usd"] == pytest.approx(
        ledger.rolling_seat_spend("=cmd|'/C calc'!A0", hours=24)
    )

    # Formula-injection neutralization in CSV
    csv_text = finops_chargeback_csv(report)
    assert "'=cmd|'/C calc'!A0" in csv_text
    assert "'+evil-team" in csv_text
    assert "'@repo-x" in csv_text

    # HTTP /api/finops/export (JSON & CSV)
    app = create_app(CacheSurgeonSettings(data_dir=data_dir, policy=GuardrailPolicy(sentinel_enabled=False)))
    with TestClient(app) as client:
        r_json = client.get("/api/finops/export?format=json&days=30")
        assert r_json.status_code == 200
        assert r_json.json()["totals"]["total_context_tokens_saved"] == 280
        r_csv = client.get("/api/finops/export?format=csv&days=30")
        assert r_csv.status_code == 200
        assert "text/csv" in r_csv.headers["content-type"]
        assert "'=cmd|" in r_csv.text

    # CLI cachesurgeon finops export --format json|csv --days 30
    rc_j = cli_main(["--data-dir", str(data_dir), "finops", "export", "--format", "json", "--days", "30"])
    assert rc_j == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["totals"]["total_blocked_loop_saved_usd"] == pytest.approx(0.25)

    rc_c = cli_main(["--data-dir", str(data_dir), "finops", "export", "--format", "csv", "--days", "30"])
    assert rc_c == 0
    cli_csv = capsys.readouterr().out
    assert "'=cmd|" in cli_csv


# ---------------------------------------------------------------------------
# v0.5.0 PBI Audit Regressions: Missing exp, Mapped finops_admin, Format 400, CSV Whitespace
# ---------------------------------------------------------------------------


def test_pbi_jwt_missing_exp_rejected() -> None:
    ed_priv, ed_jwk = _make_ed25519_keypair("ed-noexp")
    tok_no_exp = _sign_jwt(
        {"sub": "u-noexp", "iss": "https://idp.acme.test", "aud": "cachesurgeon"},
        ed_priv,
        alg="EdDSA",
        kid="ed-noexp",
    )
    with pytest.raises(JWTVerificationError):
        verify_jwt(tok_no_exp, jwks=[ed_jwk], issuer="https://idp.acme.test", audience="cachesurgeon")


def test_pbi_mapped_finops_key_rbac_format_400_and_csv_whitespace(tmp_path: Path) -> None:
    from cachesurgeon.storage.ledger import _csv_safe

    assert _csv_safe("\n=CMD|calc").startswith("'")
    assert _csv_safe(" =CMD|calc").startswith("'")

    app = create_app(
        CacheSurgeonSettings(
            data_dir=tmp_path / "rbac_pbi",
            admin_token="adm_tok_strict",
            oidc_required=False,
            proxy_api_key_identities={
                "cs_finops_key": {"seat_id": "fin-bot", "team": "finance", "role": "finops_admin"},
            },
            policy=GuardrailPolicy(sentinel_enabled=False),
        )
    )
    with TestClient(app) as client:
        hdr = {"X-CacheSurgeon-Key": "cs_finops_key"}
        assert client.get("/api/finops/export?format=json", headers=hdr).status_code == 200
        assert client.post("/api/policies", headers=hdr, json={"redact_pii": False}).status_code == 403
        assert client.get("/api/finops/export?format=xml", headers=hdr).status_code == 400
        # M-3: FinOps read-only Cockpit Sentinel observability works; mutations remain admin-only
        assert client.get("/api/sentinel/status", headers=hdr).status_code == 200
        assert client.get("/api/sentinel/pins", headers=hdr).status_code == 200
        assert client.get("/api/sentinel/forensics", headers=hdr).status_code == 200
        assert client.post("/api/sentinel/pins/foo/approve", headers=hdr).status_code == 403
        # Cockpit read-only flag for finops_admin vs admin
        fin_metrics = client.get("/api/metrics", headers=hdr).json()
        assert fin_metrics["viewer_role"] == "finops_admin"
        assert fin_metrics["can_mutate"] is False
        adm_hdr = {"X-CacheSurgeon-Admin-Token": "adm_tok_strict"}
        adm_metrics = client.get("/api/metrics", headers=adm_hdr).json()
        assert adm_metrics["viewer_role"] == "admin"
        assert adm_metrics["can_mutate"] is True
        # L-2: days < 1 returns 400 and JSON includes cost_basis
        assert client.get("/api/finops/export?days=0", headers=hdr).status_code == 400
        assert client.get("/api/finops/export?days=-5", headers=hdr).status_code == 400
        assert (
            client.get("/api/finops/export?format=json", headers=hdr).json()["cost_basis"]
            == "modeled_bundled_pricing_not_invoice"
        )
        # L-3: malformed JSON returns 400 and non-object returns 422 on blackbox endpoints
        assert (
            client.post("/api/blackbox/simulate", headers={**adm_hdr, "Content-Type": "application/json"}, content=b"{bad").status_code
            == 400
        )
        assert (
            client.post("/api/blackbox/autopilot", headers={**adm_hdr, "Content-Type": "application/json"}, content=b"{bad").status_code
            == 400
        )
        assert client.post("/api/blackbox/simulate", headers=adm_hdr, json=["not-an-object"]).status_code == 422


def test_cli_version_and_start_env_defaults(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from cachesurgeon import __version__
    from cachesurgeon.cli import _default_start_host, _default_start_port

    with pytest.raises(SystemExit) as exc:
        cli_main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"cachesurgeon {__version__}"

    monkeypatch.setenv("CACHESURGEON_HOST", "0.0.0.0")
    monkeypatch.setenv("PORT", "9001")
    monkeypatch.delenv("CACHESURGEON_PORT", raising=False)
    assert _default_start_host() == "0.0.0.0"
    assert _default_start_port() == 9001

    monkeypatch.setenv("CACHESURGEON_PORT", "9002")
    assert _default_start_port() == 9002

    monkeypatch.setenv("CACHESURGEON_PORT", "not-a-port")
    assert _default_start_port() == 9001

    monkeypatch.delenv("CACHESURGEON_PORT", raising=False)
    monkeypatch.setenv("PORT", "99999")
    assert _default_start_port() == 8787


def test_pbi_h1_byok_bearer_preserved_for_header_auth_and_stripped_for_bearer_jwt(tmp_path: Path) -> None:
    observed_auth_headers: list[str | None] = []

    def _mock_transport(request: httpx.Request) -> httpx.Response:
        observed_auth_headers.append(request.headers.get("authorization"))
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-byok",
                "object": "chat.completion",
                "model": "gpt-4.1",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
            },
        )

    ed_priv, ed_jwk = _make_ed25519_keypair("ed-byok")
    now = int(time.time())
    jwt_tok = _sign_jwt(
        {"sub": "dev@acme.test", "team": "alpha", "role": "developer", "iss": "https://idp.acme.test", "aud": "cachesurgeon", "exp": now + 600},
        ed_priv,
        alg="EdDSA",
        kid="ed-byok",
    )

    app = create_app(
        CacheSurgeonSettings(
            data_dir=tmp_path / "byok_h1",
            openai_upstream="https://openai.mock.test/v1",
            oidc_issuer="https://idp.acme.test",
            oidc_audience="cachesurgeon",
            oidc_jwks_json=json.dumps({"keys": [ed_jwk]}),
            oidc_required=True,
            proxy_api_key_identities={
                "cs-mapped-key-1": {"seat_id": "alice", "team": "alpha", "role": "developer"},
            },
            policy=GuardrailPolicy(sentinel_enabled=False),
        )
    )
    with TestClient(app) as client:
        old_client = app.state.runtime._client
        app.state.runtime._client = httpx.AsyncClient(transport=httpx.MockTransport(_mock_transport))
        try:
            # 1. X-CacheSurgeon-JWT + BYOK OpenAI Bearer -> must preserve Bearer!
            r1 = client.post(
                "/v1/chat/completions",
                headers={
                    "X-CacheSurgeon-JWT": jwt_tok,
                    "Authorization": "Bearer sk-real-openai-byok-jwt",
                },
                json={"model": "gpt-4.1", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert r1.status_code == 200
            assert observed_auth_headers[-1] == "Bearer sk-real-openai-byok-jwt"

            # 2. Mapped X-CacheSurgeon-Key + BYOK OpenAI Bearer -> must preserve Bearer!
            r2 = client.post(
                "/v1/chat/completions",
                headers={
                    "X-CacheSurgeon-Key": "cs-mapped-key-1",
                    "Authorization": "Bearer sk-real-openai-byok-key",
                },
                json={"model": "gpt-4.1", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert r2.status_code == 200
            assert observed_auth_headers[-1] == "Bearer sk-real-openai-byok-key"

            # 3. Authorization: Bearer <jwt> (without X-CacheSurgeon-JWT) -> must strip JWT!
            r3 = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {jwt_tok}"},
                json={"model": "gpt-4.1", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert r3.status_code == 200
            assert observed_auth_headers[-1] is None
        finally:
            asyncio.run(app.state.runtime._client.aclose())
            app.state.runtime._client = old_client


def test_pbi_l2_rolling_team_spend_normalizes_empty_team(tmp_path: Path) -> None:
    ledger = TelemetryLedger(tmp_path / "team_norm.db")
    ledger.record_request(
        {
            "created_at": datetime.now(timezone.utc).isoformat(),
            "session_id": "s-empty-team",
            "provider": "openai",
            "original_model": "gpt-4.1",
            "target_model": "gpt-4.1",
            "team": "",
            "actual_cost_usd": 1.25,
            "is_demo": False,
        }
    )
    assert ledger.rolling_team_spend("default", hours=24) == pytest.approx(1.25)
    report = ledger.finops_chargeback(days=7, include_demo=False, team="default")
    assert report["cost_basis"] == "modeled_bundled_pricing_not_invoice"
    assert report["by_team"][0]["team"] == "default"
    assert report["by_team"][0]["rolling_24h_team_spend_usd"] == pytest.approx(1.25)
