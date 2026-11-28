"""Production hardening tests: admin/proxy auth, HMAC billing webhooks, SSE re-hydration, Prometheus, and history stabilization."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings
from cachesurgeon.engine import PrefixSurgeon, SecretVault, StreamRehydrator
from cachesurgeon.licensing import generate_keypair, verify_license_key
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


def test_admin_auth_security_headers_prometheus_and_billing_webhook(tmp_path: Path) -> None:
    priv, pub = generate_keypair()
    webhook_secret = "whsec_test_987654"
    settings = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        admin_token="adm_secret_token",
        proxy_api_keys=["cs_vk_123"],
        webhook_secret=webhook_secret,
        vendor_private_key_b64=priv,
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

        # Billing webhook rejects bad signature and mints valid Ed25519 key on valid Stripe HMAC
        stripe_payload = json.dumps(
            {
                "type": "checkout.session.completed",
                "data": {
                    "object": {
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

        ts = "1700000000"
        sig = hmac.new(webhook_secret.encode(), f"{ts}.".encode() + stripe_payload, hashlib.sha256).hexdigest()
        ok = client.post(
            "/api/webhooks/billing",
            content=stripe_payload,
            headers={"Stripe-Signature": f"t={ts},v1={sig}"},
        )
        assert ok.status_code == 200
        minted = ok.json()
        assert minted["provisioned"] is True
        assert minted["tier"] == "team"
        assert minted["org"] == "Hyperion Labs"
        assert minted["seats"] == 20

        verified = verify_license_key(minted["license_key"], pub)
        assert verified.valid is True
        assert verified.tier == "team"
        assert verified.org == "Hyperion Labs"
