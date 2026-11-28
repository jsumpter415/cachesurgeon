"""Stripe / LemonSqueezy HMAC webhook verification and automatic Ed25519 license minting."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from cachesurgeon.licensing.keys import issue_license_key


def verify_hmac_signature(
    raw_body: bytes,
    secret: str,
    signature_header: str,
) -> bool:
    """Verifies either plain hex HMAC-SHA256 (LemonSqueezy / generic) or Stripe `t=...,v1=...` format."""
    if not secret or not signature_header:
        return False
    sig = signature_header.strip()

    # Stripe format: t=<unix_ts>,v1=<hex_hmac_of_t.body>
    if "t=" in sig and "v1=" in sig:
        parts = dict(item.split("=", 1) for item in sig.split(",") if "=" in item)
        ts = parts.get("t", "")
        v1 = parts.get("v1", "")
        if not ts or not v1:
            return False
        signed_payload = f"{ts}.".encode("utf-8") + raw_body
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, v1)

    # Plain hex HMAC-SHA256 (LemonSqueezy `X-Signature` or `X-CacheSurgeon-Signature`)
    cleaned = sig.removeprefix("sha256=")
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, cleaned)


def provision_from_webhook(
    event: dict[str, Any],
    vendor_private_key_b64: str,
) -> dict[str, Any]:
    """Extracts customer tier/org/seats from Stripe, LemonSqueezy, or direct webhook JSON and mints a key."""
    # Support Stripe checkout.session.completed, LemonSqueezy order_created, and direct payloads
    data_obj = (
        event.get("data", {}).get("object")
        if isinstance(event.get("data"), dict) and isinstance(event["data"].get("object"), dict)
        else event.get("data", {}).get("attributes")
        if isinstance(event.get("data"), dict) and isinstance(event["data"].get("attributes"), dict)
        else event
    )
    meta = (
        data_obj.get("metadata")
        or event.get("meta", {}).get("custom_data")
        or {}
    )
    if not isinstance(meta, dict):
        meta = {}

    tier = str(meta.get("tier") or data_obj.get("tier") or "pro").strip().lower()
    if tier not in ("pro", "team", "enterprise"):
        tier = "pro"

    customer_email = str(
        (data_obj.get("customer_details") or {}).get("email")
        or data_obj.get("user_email")
        or data_obj.get("customer_email")
        or meta.get("email")
        or ""
    ).strip()
    org = str(
        meta.get("org")
        or data_obj.get("org")
        or (customer_email.split("@")[-1] if "@" in customer_email else "Licensed Customer")
    ).strip()
    seats = int(meta.get("seats") or data_obj.get("seats") or (25 if tier == "team" else 1))
    valid_days = int(meta.get("valid_days") or data_obj.get("valid_days") or 365)

    license_key = issue_license_key(
        private_key_b64=vendor_private_key_b64,
        tier=tier,
        org=org,
        seats=seats,
        valid_days=valid_days,
    )
    return {
        "provisioned": True,
        "tier": tier,
        "org": org,
        "seats": seats,
        "customer_email": customer_email,
        "license_key": license_key,
    }
