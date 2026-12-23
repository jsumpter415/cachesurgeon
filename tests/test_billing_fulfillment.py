"""Payment confirmation and durable, retryable license delivery through the webhook API."""

import hashlib
import hmac
import asyncio
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import httpx
import pytest
from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings
from cachesurgeon.licensing import generate_keypair, verify_license_key
from cachesurgeon.licensing.billing import send_license_email, verify_hmac_signature
from cachesurgeon.proxy.server import create_app
from cachesurgeon.storage import TelemetryLedger


@pytest.fixture
def billing(tmp_path):
    private, public = generate_keypair()
    cfg = CacheSurgeonSettings(
        data_dir=tmp_path, webhook_secret="local_test_webhook_secret", vendor_private_key_b64=private,
        admin_token="test_admin", resend_api_key="re_test", email_from="CacheSurgeon <licenses@example.com>",
        owner_email="", billing_portal_url="https://example.com/billing",
    )
    return cfg, public


def checkout(status="paid", event_id="evt_test_1", session_id="cs_test_1", **metadata):
    return {"id": event_id, "livemode": False, "type": "checkout.session.completed", "data": {"object": {
        "id": session_id, "mode": "subscription", "payment_status": status,
        "customer_details": {"email": "buyer@example.com"},
        "metadata": {"tier": "pro", "seats": "1", "valid_days": "35", **metadata},
    }}}


def post(client, cfg, event):
    raw = json.dumps(event).encode()
    timestamp = str(int(time.time()))
    signature = hmac.new(cfg.webhook_secret.encode(), timestamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
    return client.post("/api/webhooks/billing", content=raw,
                       headers={"Stripe-Signature": f"t={timestamp},v1={signature}"})


@pytest.mark.parametrize("status", ["unpaid", None, "", "unknown"])
def test_unconfirmed_checkout_never_mints_or_emails(billing, monkeypatch, status):
    cfg, _ = billing
    async def unexpected(*args, **kwargs):
        pytest.fail("An unconfirmed checkout must never send a license")
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", unexpected)
    with TestClient(create_app(cfg)) as client:
        response = post(client, cfg, checkout(status))
    assert response.status_code == 200
    assert response.json()["provisioned"] is False
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM issued_licenses").fetchone()[0] == 0


@pytest.mark.parametrize("tier,seats,days", [("pro", 1, 35), ("pro", 1, 370), ("team", 25, 35), ("team", 25, 370)])
def test_failed_email_retries_original_license_after_restart(billing, monkeypatch, tier, seats, days):
    cfg, public = billing
    attempts = []
    async def delivery(result, **kwargs):
        attempts.append((result.copy(), kwargs.copy()))
        return {"sent": len(attempts) > 1, "mode": "direct_buyer"}
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivery)
    event = checkout(tier=tier, seats=str(seats), valid_days=str(days))
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, event).status_code == 503
    # A new runtime and deliberately changed input/config must reuse the original delivery.
    event["data"]["object"]["metadata"]["valid_days"] = "999"
    cfg.billing_portal_url = "https://changed.example.com"
    with TestClient(create_app(cfg)) as client:
        response = post(client, cfg, event)
        assert response.status_code == 200
        body = response.json()
        assert "license_key" not in body and "customer_email" not in body
        assert body["key_fingerprint"]
        key = attempts[0][0]["license_key"]
        activation = client.post("/api/license", json={"license_key": key, "public_key_b64": public},
                                 headers={"Authorization": "Bearer test_admin"})
        assert activation.status_code == 200
        assert activation.json()["license"]["tier"] == tier
        assert post(client, cfg, event).json()["duplicate"] is True
    assert len(attempts) == 2
    assert attempts[0] == attempts[1]
    status = verify_license_key(key, public)
    assert status.valid and status.tier == tier and status.seats == seats
    assert body["valid_days"] == days
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM issued_licenses").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM processed_webhook_events").fetchone()[0] == 1
        encrypted = conn.execute("SELECT payload_encrypted FROM billing_fulfillments").fetchone()[0]
        assert key not in encrypted and "buyer@example.com" not in encrypted


def test_delayed_payment_waits_then_fulfills_session_once(billing, monkeypatch):
    cfg, _ = billing
    calls = []
    async def delivered(*args, **kwargs):
        calls.append(1)
        return {"sent": True}
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivered)
    event = checkout("unpaid")
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, event).json()["provisioned"] is False
        event["id"] = "evt_async"
        event["type"] = "checkout.session.async_payment_succeeded"
        event["data"]["object"]["payment_status"] = "paid"
        assert post(client, cfg, event).status_code == 200
        event["id"] = "evt_completed_paid"
        event["type"] = "checkout.session.completed"
        assert post(client, cfg, event).json()["duplicate"] is True
    assert len(calls) == 1


def test_concurrent_delivery_and_expired_lease(billing, monkeypatch):
    cfg, _ = billing
    started, release = Event(), Event()
    calls = []
    async def delivered(*args, **kwargs):
        calls.append(1)
        started.set()
        while not release.is_set():
            await asyncio.sleep(0.01)
        return {"sent": True}
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivered)
    with TestClient(create_app(cfg)) as one, TestClient(create_app(cfg)) as two:
        with ThreadPoolExecutor() as pool:
            pending = pool.submit(post, one, cfg, checkout())
            try:
                assert started.wait(5)
                assert post(two, cfg, checkout()).status_code == 503
            finally:
                release.set()
            assert pending.result(timeout=5).status_code == 200
    assert len(calls) == 1
    ledger = TelemetryLedger(cfg.db_path)
    with sqlite3.connect(cfg.db_path) as conn:
        conn.execute("UPDATE billing_fulfillments SET status='sending', claim_token='crashed', lease_until=0")
    token = ledger.claim_billing_delivery("False/checkout/cs_test_1")
    assert token and token != "crashed"
    assert ledger.finish_billing_delivery("False/checkout/cs_test_1", "crashed", sent=True,
                                         event_id="evt_old", event_type="checkout.session.completed") is False


def test_resend_timeout_retries_with_identical_body_and_idempotency_key(billing, monkeypatch):
    cfg, _ = billing
    requests = []
    def transport(request):
        requests.append(request)
        if len(requests) == 1:
            raise httpx.ReadTimeout("Simulated lost response after acceptance")
        return httpx.Response(200, json={"id": "re_test"})
    async def delivery(result, **kwargs):
        async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
            return await send_license_email(result, client=client, **kwargs)
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivery)
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, checkout()).status_code == 503
        assert post(client, cfg, checkout()).status_code == 200
    assert len(requests) == 2
    assert requests[0].content == requests[1].content
    assert requests[0].headers["Idempotency-Key"] == requests[1].headers["Idempotency-Key"]


@pytest.mark.parametrize("tier,seats", [("pro", "1"), ("team", "25")])
def test_no_payment_required_checkout_is_preserved(billing, monkeypatch, tier, seats):
    cfg, _ = billing
    async def delivered(*args, **kwargs):
        return {"sent": True}
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivered)
    with TestClient(create_app(cfg)) as client:
        response = post(client, cfg, checkout("no_payment_required", tier=tier, seats=seats))
        assert response.status_code == 200
        assert response.json()["provisioned"] and response.json()["tier"] == tier


def test_missing_email_config_is_retryable_without_claiming_event(billing):
    cfg, _ = billing
    cfg.resend_api_key = ""
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, checkout()).status_code == 503
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM processed_webhook_events").fetchone()[0] == 0


def test_captured_stripe_test_checkout_to_license_activation(billing, monkeypatch):
    """Replay a real hosted test payment; email transport is isolated, not inbox verification."""
    cfg, public = billing
    event = json.loads((Path(__file__).parent / "fixtures" / "stripe_checkout_completed.json").read_text())
    sent_payloads = []
    emitted_results = []
    def accepted(request):
        sent_payloads.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "re_local_capture"})
    async def delivery(result, **kwargs):
        emitted_results.append(result.copy())
        async with httpx.AsyncClient(transport=httpx.MockTransport(accepted)) as client:
            return await send_license_email(result, client=client, **kwargs)
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivery)
    with TestClient(create_app(cfg)) as client:
        response = post(client, cfg, event)
        assert response.status_code == 200
        result = response.json()
        assert "license_key" not in result and "customer_email" not in result
        assert "recipient" not in result["email_delivery"]
        assert "bcc" not in result["email_delivery"]
        assert result["email_delivery"]["sent"] is True
        assert result["email_delivery"]["resend_id"] == "re_local_capture"
        minted_key = emitted_results[0]["license_key"]
        status = verify_license_key(minted_key, public)
        assert status.valid and status.tier == "pro" and status.seats == 1
        assert result["valid_days"] == 35
        assert sent_payloads[0]["to"] == ["cachesurgeon-test@example.com"]
        assert minted_key in sent_payloads[0]["text"]
        for part in ("text", "html"):
            assert "License / Pro" in sent_payloads[0][part]
            assert "Activate License Key" in sent_payloads[0][part]
            assert "CACHESURGEON_LICENSE_KEY" in sent_payloads[0][part]
            assert "running gateway only" in sent_payloads[0][part]
        activated = client.post("/api/license", json={"license_key": minted_key, "public_key_b64": public},
                                headers={"Authorization": "Bearer test_admin"})
        assert activated.status_code == 200 and activated.json()["license"]["tier"] == "pro"
        assert post(client, cfg, event).json()["duplicate"] is True
        assert len(sent_payloads) == 1


def test_renewal_and_generic_billing_preserve_their_delivery_paths(billing, monkeypatch):
    cfg, public = billing
    delivered_results = []
    async def delivered(result, *args, **kwargs):
        delivered_results.append(result.copy())
        return {"sent": True}
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivered)
    with TestClient(create_app(cfg)) as client:
        invoice = {"id": "evt_renewal", "type": "invoice.paid", "data": {"object": {
            "id": "in_test_renewal", "billing_reason": "subscription_cycle", "customer_email": "buyer@example.com",
            "parent": {"subscription_details": {"metadata": {"tier": "team", "seats": "25", "valid_days": "370"}}},
        }}}
        renewed = post(client, cfg, invoice)
        assert renewed.status_code == 200 and renewed.json()["valid_days"] == 370
        assert "license_key" not in renewed.json()
        assert verify_license_key(delivered_results[0]["license_key"], public).tier == "team"
        invoice["id"] = "evt_initial_invoice"
        invoice["data"]["object"]["billing_reason"] = "subscription_create"
        assert post(client, cfg, invoice).json()["ignored"] is True
        direct = post(client, cfg, {"id": "generic_order", "tier": "pro", "customer_email": "buyer@example.com"})
        assert direct.status_code == 200 and direct.json()["provisioned"] is True


def test_existing_processed_events_remain_deduplicated(billing, monkeypatch):
    cfg, _ = billing
    ledger = TelemetryLedger(cfg.db_path)
    assert ledger.claim_webhook_event("evt_test_1", "checkout.session.completed")
    async def unexpected(*args, **kwargs):
        pytest.fail("Legacy processed events must not be resent automatically")
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", unexpected)
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, checkout()).json()["duplicate"] is True
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM billing_fulfillments").fetchone()[0] == 0


def test_restart_recovers_crash_after_provider_accepts_before_local_commit(billing, monkeypatch):
    cfg, _ = billing
    requests, delivered_keys = [], set()
    def accept_once(request):
        requests.append(request)
        delivered_keys.add(request.headers["Idempotency-Key"])
        return httpx.Response(200, json={"id": "re_accepted_before_crash"})
    async def delivery(result, **kwargs):
        async with httpx.AsyncClient(transport=httpx.MockTransport(accept_once)) as client:
            return await send_license_email(result, client=client, **kwargs)
    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivery)
    original_finish = TelemetryLedger.finish_billing_delivery
    def crash(*args, **kwargs):
        raise RuntimeError("Simulated process loss before delivery commit")
    monkeypatch.setattr(TelemetryLedger, "finish_billing_delivery", crash)
    with TestClient(create_app(cfg), raise_server_exceptions=False) as client:
        assert post(client, cfg, checkout()).status_code == 500
    monkeypatch.setattr(TelemetryLedger, "finish_billing_delivery", original_finish)
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT status FROM billing_fulfillments").fetchone()[0] == "sending"
        # Simulate the 60-second lease elapsing during process downtime.
        conn.execute("UPDATE billing_fulfillments SET lease_until = 0")
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, checkout()).status_code == 200
        assert post(client, cfg, checkout()).json()["duplicate"] is True
    assert len(requests) == 2 and len(delivered_keys) == 1
    assert requests[0].content == requests[1].content
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM issued_licenses").fetchone()[0] == 1


def test_stripe_webhook_signature_freshness_and_generic_hmac_preserved() -> None:
    secret = "whsec_test_secret"
    body = b'{"id":"evt_1","type":"checkout.session.completed"}'
    now_ts = 1_750_000_000

    def _stripe_header(ts: str, key: str = secret) -> str:
        sig = hmac.new(key.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        return f"t={ts},v1={sig}"

    # Fresh signature within 300s window passes
    assert verify_hmac_signature(body, secret, _stripe_header(str(now_ts - 299)), now=now_ts) is True
    assert verify_hmac_signature(body, secret, _stripe_header(str(now_ts + 299)), now=now_ts) is True
    # Rotated multi-v1 header with fresh timestamp passes
    rotated = f"t={now_ts},v1=0000old,v1=" + hmac.new(
        secret.encode(), f"{now_ts}.".encode() + body, hashlib.sha256
    ).hexdigest()
    assert verify_hmac_signature(body, secret, rotated, now=now_ts) is True

    # Stale (>300s old), far-future (>300s ahead), non-numeric, and zero timestamps fail
    assert verify_hmac_signature(body, secret, _stripe_header(str(now_ts - 301)), now=now_ts) is False
    assert verify_hmac_signature(body, secret, _stripe_header(str(now_ts + 301)), now=now_ts) is False
    assert verify_hmac_signature(body, secret, _stripe_header("not-a-ts"), now=now_ts) is False
    assert verify_hmac_signature(body, secret, _stripe_header("0"), now=now_ts) is False

    # Generic / LemonSqueezy plain-hex HMAC (no t=/v1=) remains unaffected
    generic_sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_hmac_signature(body, secret, generic_sig, now=now_ts) is True
    assert verify_hmac_signature(body, secret, f"sha256={generic_sig}", now=now_ts) is True


def test_webhook_rejects_stale_timestamp_and_malformed_json_cleanly(billing) -> None:
    cfg, _ = billing
    with TestClient(create_app(cfg)) as client:
        # Stale Stripe timestamp -> 401
        raw_ok = json.dumps(checkout()).encode()
        stale_ts = str(int(time.time()) - 600)
        stale_sig = hmac.new(
            cfg.webhook_secret.encode(), f"{stale_ts}.".encode() + raw_ok, hashlib.sha256
        ).hexdigest()
        r_stale = client.post(
            "/api/webhooks/billing",
            content=raw_ok,
            headers={"Stripe-Signature": f"t={stale_ts},v1={stale_sig}"},
        )
        assert r_stale.status_code == 401

        # Validly signed malformed JSON -> 400 (not 500)
        bad_json = b"{not valid json"
        fresh_ts = str(int(time.time()))
        bad_sig = hmac.new(
            cfg.webhook_secret.encode(), f"{fresh_ts}.".encode() + bad_json, hashlib.sha256
        ).hexdigest()
        r_bad = client.post(
            "/api/webhooks/billing",
            content=bad_json,
            headers={"Stripe-Signature": f"t={fresh_ts},v1={bad_sig}"},
        )
        assert r_bad.status_code == 400

        # Validly signed non-object JSON -> 400
        list_json = b"[1, 2, 3]"
        list_sig = hmac.new(
            cfg.webhook_secret.encode(), f"{fresh_ts}.".encode() + list_json, hashlib.sha256
        ).hexdigest()
        r_list = client.post(
            "/api/webhooks/billing",
            content=list_json,
            headers={"Stripe-Signature": f"t={fresh_ts},v1={list_sig}"},
        )
        assert r_list.status_code == 400


@pytest.mark.parametrize("reason,total,due,paid,want_delivery", [
    ("subscription_update", 0, 0, 0, False),
    ("subscription_update", 29900, 29900, 29900, True),
    ("subscription_cycle", 29900, 29900, 29900, True),
    ("subscription_cycle", 0, 0, 0, True),  # Fully discounted renewal.
    ("subscription_update", 29900, 0, 0, True),  # Covered by account credit.
    ("subscription_update", 0, 50, 50, True),  # Outstanding balance collected.
    ("subscription_update", None, 0, 0, True),
    ("subscription_update", 0, None, 0, True),
    ("subscription_update", 0, 0, None, True),
])
def test_invoice_delivery_requires_more_than_a_free_adjustment(
    billing, monkeypatch, reason, total, due, paid, want_delivery
):
    """Ignore only adjustment invoices with three explicit zeros, including on retry."""
    cfg, _ = billing
    deliveries = []

    async def record_delivery(result, **kwargs):
        deliveries.append(result["tier"])
        return {"sent": True, "mode": "direct_buyer"}

    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", record_delivery)
    amounts = {"amount_paid": paid, "amount_due": due, "total": total}
    invoice = {
        "id": "in_adjustment",
        "billing_reason": reason,
        "status": "paid",
        "currency": "usd",
        **{key: value for key, value in amounts.items() if value is not None},
        "customer_email": "test@example.invalid",
        "parent": {"subscription_details": {"metadata": {
            "tier": "team", "seats": "25", "valid_days": "35",
        }}},
    }
    event = {"id": "evt_adjustment", "type": "invoice.paid", "livemode": False, "data": {"object": invoice}}
    with TestClient(create_app(cfg)) as client:
        first = post(client, cfg, event)
        repeat = post(client, cfg, event)
        assert first.status_code == repeat.status_code == 200
        assert deliveries == (["team"] if want_delivery else [])
        assert first.json()["provisioned"] is want_delivery
        assert repeat.json()["duplicate" if want_delivery else "ignored"]
    with sqlite3.connect(cfg.db_path) as db:
        for table in ("issued_licenses", "billing_fulfillments"):
            assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == int(want_delivery)


@pytest.mark.parametrize("event_kind", ["checkout", "renewal"])
@pytest.mark.parametrize("field,bad_value", [
    ("tier", ""), ("tier", "unknown"), ("valid_days", None), ("valid_days", "0"),
    ("seats", "-1"), ("seats", "many"), ("seats", "26"), ("valid_days", "2147483647"),
])
def test_subscription_never_guesses_a_paid_entitlement(billing, monkeypatch, event_kind, field, bad_value):
    cfg, _ = billing

    async def unexpected(*args, **kwargs):
        pytest.fail("Incomplete plan metadata must not trigger delivery")

    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", unexpected)
    event = checkout(tier="team", seats="25")
    metadata = event["data"]["object"]["metadata"]
    if bad_value is None:
        del metadata[field]
    else:
        metadata[field] = bad_value
    if event_kind == "renewal":
        event["type"] = "invoice.paid"
        event["data"]["object"] = {
            "id": "in_missing_metadata", "billing_reason": "subscription_cycle",
            "customer_email": "buyer@example.com",
            "parent": {"subscription_details": {"metadata": metadata}},
        }
    with TestClient(create_app(cfg)) as client:
        response = post(client, cfg, event)
        assert response.status_code == 422
        assert "metadata" in response.json()["detail"]
    with sqlite3.connect(cfg.db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM issued_licenses").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM billing_fulfillments").fetchone()[0] == 0


@pytest.mark.parametrize("problem", ["sender", "buyer"])
def test_live_checkout_requires_direct_delivery_before_queuing(billing, monkeypatch, problem):
    cfg, _ = billing
    cfg.owner_email = "operator@example.com"
    event = checkout()
    event["livemode"] = True
    sender = cfg.email_from
    if problem == "sender":
        cfg.email_from = "CacheSurgeon <onboarding@resend.dev>"
    else:
        event["data"]["object"].pop("customer_details")
        event["data"]["object"]["metadata"]["email"] = cfg.owner_email

    deliveries = []

    async def delivered(result, **kwargs):
        deliveries.append(result["customer_email"])
        return {"sent": True, "mode": "direct_buyer"}

    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivered)
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, event).status_code == 503
        assert deliveries == []
        with sqlite3.connect(cfg.db_path) as db:
            assert db.execute("SELECT COUNT(*) FROM billing_fulfillments").fetchone()[0] == 0
        cfg.email_from = sender
        event["data"]["object"]["customer_details"] = {"email": "buyer@example.com"}
        assert post(client, cfg, event).status_code == 200
        assert post(client, cfg, event).json()["duplicate"] is True
        assert deliveries == ["buyer@example.com"]


@pytest.mark.parametrize("conflict", [
    {"tier": "pro"}, {"seats": "26"}, {"valid_days": "2147483647"}, {},
])
def test_subscription_invoice_does_not_mix_or_guess_plan_fields(billing, monkeypatch, conflict):
    cfg, _ = billing

    async def unexpected(*args, **kwargs):
        pytest.fail("Never issue a guessed subscription plan")

    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", unexpected)
    original = {"tier": "team", "seats": "25", "valid_days": "35"}
    # Even without billing_reason, the subscription parent identifies the source.
    details = {"metadata": original if conflict else {}, "subscription": "sub_example"}
    event = {"id": "evt_invoice", "type": "invoice.paid", "data": {"object": {
        "id": "in_test", "billing_reason": None, "customer_email": "buyer@example.com",
        "metadata": conflict, "parent": {"subscription_details": details},
    }}}
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, event).status_code == 422


def test_frozen_live_delivery_requires_reconciliation_on_buyer_change(billing, monkeypatch):
    cfg, _ = billing
    attempts = []

    async def delivery(result, **kwargs):
        attempts.append(result["customer_email"])
        return {"sent": len(attempts) > 1, "mode": "direct_buyer"}

    monkeypatch.setattr("cachesurgeon.proxy.server.send_license_email", delivery)
    event = checkout()
    event["livemode"] = True
    with TestClient(create_app(cfg)) as client:
        assert post(client, cfg, event).status_code == 503
        event["data"]["object"]["customer_details"]["email"] = "changed@example.com"
        assert post(client, cfg, event).status_code == 503
        assert attempts == ["buyer@example.com"]
        event["data"]["object"]["customer_details"]["email"] = "buyer@example.com"
        assert post(client, cfg, event).status_code == 200
        assert attempts == ["buyer@example.com"] * 2
