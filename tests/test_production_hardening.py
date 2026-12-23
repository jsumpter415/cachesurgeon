"""Production hardening tests: admin/proxy auth, HMAC billing webhooks, SSE re-hydration, Prometheus, and history stabilization."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings
from cachesurgeon.engine import PrefixSurgeon, SecretVault, StreamRehydrator
from cachesurgeon.licensing import (
    generate_keypair,
    provision_from_webhook,
    send_license_email,
    verify_license_key,
)
from cachesurgeon.proxy.server import create_app


def test_stream_rehydrator_handles_split_sse_chunks() -> None:
    vault = SecretVault()
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    scrubbed, report = vault.scrub_payload(
        {"messages": [{"role": "user", "content": f"key={aws}"}]},
        session_id="sse1",
        mode="reversible",
    )
    assert report.count == 1
    token = scrubbed["messages"][0]["content"].split("key=")[1]

    # Split the vault token into tiny 3-character SSE chunks
    chunks = ["export AWS=", token[:4], token[4:10], token[10:16], token[16:], " && echo ok"]
    rehydrator = StreamRehydrator(vault, "sse1")
    out = "".join(rehydrator.feed(c) for c in chunks) + rehydrator.flush()
    assert f"export AWS={aws} && echo ok" == out


def test_multiturn_history_timestamp_stabilization() -> None:
    surgeon = PrefixSurgeon()
    req = {
        "model": "gpt-4.1",
        "messages": [
            {"role": "system", "content": "Base rules"},
            {"role": "user", "content": "Turn 1\nThe current local time is: 2026-11-28T05:45:23Z"},
            {"role": "assistant", "content": "Answer 1"},
            {"role": "user", "content": "Turn 2 latest prompt at 2026-11-28T05:46:11Z"},
        ],
    }
    healed, rep = surgeon.heal(req, provider="openai", session_id="mt1")
    assert "stabilized_history_metadata" in rep.fixes_applied
    # Earlier user turn timestamp pinned to hourly precision; latest turn untouched
    assert "2026-11-28T05:00:00" in healed["messages"][1]["content"]
    assert "2026-11-28T05:46:11Z" in healed["messages"][3]["content"]


def test_admin_auth_security_headers_prometheus_and_billing_webhook(tmp_path: Path, monkeypatch) -> None:
    sent_keys: list[str] = []

    async def delivered(result, *args, **kwargs):
        sent_keys.append(result["license_key"])
        return {"sent": True, "mode": "direct_buyer"}

    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivered)
    priv, pub = generate_keypair()
    webhook_secret = "whsec_test_987654"
    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        admin_token="adm_secret_token",
        proxy_api_keys=["cs_vk_123"],
        webhook_secret=webhook_secret,
        vendor_private_key_b64=priv,
        resend_api_key="re_test",
        email_from="CacheSurgeon <licenses@example.com>",
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        # Health is public and carries security headers
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.headers["X-Content-Type-Options"] == "nosniff"
        assert health.headers["X-Frame-Options"] == "DENY"

        # Admin endpoints reject unauthenticated requests
        assert client.get("/api/metrics").status_code == 401
        assert client.get("/metrics").status_code == 401
        assert client.post("/v1/chat/completions", json={"model": "gpt-4.1", "messages": []}).status_code == 401

        # Authenticated admin & Prometheus metrics succeed (Bearer header & ?token= query param)
        adm_headers = {"Authorization": "Bearer adm_secret_token"}
        assert client.get("/api/metrics", headers=adm_headers).status_code == 200
        assert client.get("/api/metrics?token=adm_secret_token").status_code == 200
        assert client.get("/api/receipt?token=adm_secret_token").status_code == 200
        prom = client.get("/metrics", headers=adm_headers)
        assert prom.status_code == 200
        assert "cachesurgeon_requests_total" in prom.text
        assert "cachesurgeon_proxy_overhead_ms" in prom.text

        # Billing webhook rejects bad signature, supports multi-v1 rotation, mints valid Ed25519 key, and deduplicates retries
        stripe_payload = json.dumps(
            {
                "id": "evt_test_idempotency_001",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": "cs_test_idempotency_001",
                        "payment_status": "paid",
                        "customer_details": {"email": "cto@hyperion.dev"},
                        "metadata": {"tier": "team", "org": "Hyperion Labs", "seats": "20"},
                    }
                },
            }
        ).encode("utf-8")

        bad = client.post(
            "/api/webhooks/billing",
            content=stripe_payload,
            headers={"Stripe-Signature": "t=1700000000,v1=deadbeef"},
        )
        assert bad.status_code == 401

        ts = str(int(time.time()))
        sig = hmac.new(webhook_secret.encode(), f"{ts}.".encode() + stripe_payload, hashlib.sha256).hexdigest()
        # Simulate Stripe secret rotation sending an old v1 alongside the active v1
        rotated_header = f"t={ts},v1=oldrotatedsig000,v1={sig}"
        ok = client.post(
            "/api/webhooks/billing",
            content=stripe_payload,
            headers={"Stripe-Signature": rotated_header},
        )
        assert ok.status_code == 200
        minted = ok.json()
        assert minted["provisioned"] is True
        assert minted["tier"] == "team"
        assert minted["org"] == "Hyperion Labs"
        assert minted["seats"] == 20

        # Replay of the exact same Stripe event ID is deduplicated idempotently
        dup = client.post(
            "/api/webhooks/billing",
            content=stripe_payload,
            headers={"Stripe-Signature": rotated_header},
        )
        assert dup.status_code == 200
        assert dup.json()["duplicate"] is True
        assert dup.json()["provisioned"] is False

        assert "license_key" not in minted
        assert "customer_email" not in minted
        assert minted["key_fingerprint"]
        assert minted["email_delivery"]["sent"] is True
        verified = verify_license_key(sent_keys[0], pub)
        assert verified.valid is True
        assert verified.tier == "team"
        assert verified.org == "Hyperion Labs"


def test_stripe_renewal_and_event_filtering() -> None:
    priv, pub = generate_keypair()

    # Initial subscription_create invoice is skipped to prevent double-minting alongside checkout.session.completed
    dup = provision_from_webhook(
        {
            "type": "invoice.paid",
            "data": {
                "object": {
                    "billing_reason": "subscription_create",
                    "customer_email": "dev@acme.io",
                }
            },
        },
        priv,
    )
    assert dup["provisioned"] is False
    assert dup["ignored"] is True

    # Monthly renewal invoice mints a valid renewed key from subscription_details.metadata
    renewal = provision_from_webhook(
        {
            "type": "invoice.paid",
            "data": {
                "object": {
                    "billing_reason": "subscription_cycle",
                    "customer_email": "dev@acme.io",
                    "subscription_details": {
                        "metadata": {"tier": "pro", "org": "Acme IO", "seats": "1", "valid_days": "35"}
                    },
                }
            },
        },
        priv,
    )
    assert renewal["provisioned"] is True
    assert renewal["event_type"] == "invoice.paid"
    assert renewal["valid_days"] == 35
    status = verify_license_key(renewal["license_key"], pub)
    assert status.valid is True
    assert status.tier == "pro"
    assert status.org == "Acme IO"

    # Unrelated Stripe event is safely ignored
    other = provision_from_webhook({"type": "payment_intent.created", "data": {"object": {}}}, priv)
    assert other["provisioned"] is False
    assert other["ignored"] is True


def test_resend_license_email_direct_and_sandbox_modes() -> None:
    sent_requests: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_requests.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"id": "re_test_123"})

    provisioned = {
        "tier": "pro",
        "org": "Hyperion Labs",
        "seats": 1,
        "valid_days": 35,
        "customer_email": "buyer@hyperion.dev",
        "license_key": "CS-PRO-testpayload.testsig",
        "event_type": "checkout.session.completed",
    }

    async def run_cases() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_client:
            # 1. Resend sandbox mode -> routes alert to founder/owner_email
            sandbox_res = await send_license_email(
                provisioned,
                resend_api_key="re_fake_key",
                email_from="CacheSurgeon <onboarding@resend.dev>",
                owner_email="founder@example.com",
                client=mock_client,
            )
            assert sandbox_res["sent"] is True
            assert sandbox_res["mode"] == "owner_alert"
            assert sandbox_res["recipient"] == "founder@example.com"

            # 2. Verified custom domain -> emails buyer directly + BCCs founder
            direct_res = await send_license_email(
                provisioned,
                resend_api_key="re_fake_key",
                email_from="CacheSurgeon <licenses@cachesurgeon.dev>",
                owner_email="founder@example.com",
                client=mock_client,
            )
            assert direct_res["sent"] is True
            assert direct_res["mode"] == "direct_buyer"
            assert direct_res["recipient"] == "buyer@hyperion.dev"
            assert direct_res["bcc"] == ["founder@example.com"]

    asyncio.run(run_cases())
    assert len(sent_requests) == 2
    assert sent_requests[0]["to"] == ["founder@example.com"]
    assert "buyer@hyperion.dev" in sent_requests[0]["text"]
    assert sent_requests[1]["to"] == ["buyer@hyperion.dev"]
    assert sent_requests[1]["bcc"] == ["founder@example.com"]
    assert "CS-PRO-testpayload.testsig" in sent_requests[1]["html"]
