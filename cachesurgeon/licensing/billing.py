"""Stripe / LemonSqueezy HMAC webhook verification, Ed25519 minting, and Resend email delivery."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from cryptography.fernet import Fernet

from cachesurgeon.licensing.keys import issue_license_key

RESEND_API_URL = "https://api.resend.com/emails"
PROVISIONABLE_EVENTS = {
    "",
    "checkout.session.completed",
    "checkout.session.async_payment_succeeded",
    "invoice.paid",
    "order_created",
    "subscription_created",
    "subscription_payment_success",
}


DEFAULT_STRIPE_TOLERANCE_SECONDS = 300


def verify_hmac_signature(
    raw_body: bytes,
    secret: str,
    signature_header: str,
    *,
    tolerance_seconds: int | None = DEFAULT_STRIPE_TOLERANCE_SECONDS,
    now: float | None = None,
) -> bool:
    """Verifies either plain hex HMAC-SHA256 (LemonSqueezy / generic) or Stripe `t=...,v1=...` format."""
    if not secret or not signature_header:
        return False
    sig = signature_header.strip()

    # Stripe format: t=<unix_ts>,v1=<hex_hmac_of_t.body>[,v1=<rotated_sig>]
    if "t=" in sig and "v1=" in sig:
        ts = ""
        v1_sigs: list[str] = []
        for item in sig.split(","):
            if "=" not in item:
                continue
            k, v = item.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k == "t" and not ts:
                ts = v
            elif k == "v1" and v:
                v1_sigs.append(v)
        if not ts or not v1_sigs:
            return False
        try:
            ts_int = int(ts)
        except ValueError:
            return False
        if ts_int <= 0:
            return False
        if tolerance_seconds is not None:
            current_ts = time.time() if now is None else float(now)
            if abs(current_ts - ts_int) > tolerance_seconds:
                return False
        signed_payload = f"{ts}.".encode("utf-8") + raw_body
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        return any(hmac.compare_digest(expected, candidate) for candidate in v1_sigs)

    # Plain hex HMAC-SHA256 (LemonSqueezy `X-Signature` or `X-CacheSurgeon-Signature`)
    cleaned = sig.removeprefix("sha256=")
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, cleaned)


class SubscriptionMetadataError(ValueError):
    """A subscription lacks the information needed to issue the purchased license."""


def _is_subscription(event_type: str, obj: dict[str, Any]) -> bool:
    if event_type.startswith("checkout.session."):
        return obj.get("mode") == "subscription"
    if event_type != "invoice.paid":
        return False
    parent = obj.get("parent")
    return (
        str(obj.get("billing_reason") or "").startswith("subscription")
        or bool(obj.get("subscription"))
        or isinstance(obj.get("subscription_details"), dict)
        or (isinstance(parent, dict) and isinstance(parent.get("subscription_details"), dict))
    )


def _extract_metadata(event: dict[str, Any], data_obj: dict[str, Any], *, subscription: bool) -> dict[str, Any]:
    """Resolve legacy and current invoice metadata without mixing conflicting entitlements."""
    parent = data_obj.get("parent")
    details = parent.get("subscription_details") if isinstance(parent, dict) else None
    legacy = data_obj.get("subscription_details")
    candidates = [
        data_obj.get("metadata"),
        legacy.get("metadata") if isinstance(legacy, dict) else None,
        details.get("metadata") if isinstance(details, dict) else None,
        event["meta"].get("custom_data") if isinstance(event.get("meta"), dict) else None,
    ]
    lines = data_obj.get("lines")
    if isinstance(lines, dict) and isinstance(lines.get("data"), list) and lines["data"]:
        first_line = lines["data"][0]
        if isinstance(first_line, dict):
            candidates.append(first_line.get("metadata"))

    merged: dict[str, Any] = {}
    for cand in reversed(candidates):
        if not isinstance(cand, dict):
            continue
        for key, value in cand.items():
            if value in (None, ""):
                continue
            if subscription and key in {"tier", "seats", "valid_days"} and key in merged:
                if str(merged[key]).strip().lower() != str(value).strip().lower():
                    raise SubscriptionMetadataError("Conflicting subscription plan metadata.")
            merged[key] = value
    return merged


def _subscription_terms(tier: str, raw_seats: Any, raw_days: Any) -> tuple[int, int]:
    """Require explicit subscription terms instead of falling back to a year of Pro."""
    if tier not in {"pro", "team", "enterprise"}:
        raise SubscriptionMetadataError("Missing or invalid subscription tier metadata.")
    try:
        seats = int(str(raw_seats))
        days = int(str(raw_days))
    except ValueError as exc:
        raise SubscriptionMetadataError("Invalid seats or valid_days in subscription metadata.") from exc
    max_seats = {"pro": 1, "team": 25, "enterprise": 2**63 - 1}  # SQLite INTEGER range.
    if not 1 <= seats <= max_seats[tier]:
        raise SubscriptionMetadataError("Seat count outside the plan limits in subscription metadata.")
    remaining_days = (datetime.max.date() - datetime.now(timezone.utc).date()).days
    if not 1 <= days <= remaining_days:
        raise SubscriptionMetadataError("Invalid license lifetime in subscription metadata.")
    return seats, days


def provision_from_webhook(
    event: dict[str, Any],
    vendor_private_key_b64: str,
) -> dict[str, Any]:
    """Extracts customer tier/org/seats from Stripe, LemonSqueezy, or direct webhook JSON and mints a key."""
    event_type = str(event.get("type") or event.get("meta", {}).get("event_name") or "").strip()
    if event_type and event_type not in PROVISIONABLE_EVENTS:
        return {"provisioned": False, "ignored": True, "event_type": event_type}

    data_obj = (
        event.get("data", {}).get("object")
        if isinstance(event.get("data"), dict) and isinstance(event["data"].get("object"), dict)
        else event.get("data", {}).get("attributes")
        if isinstance(event.get("data"), dict) and isinstance(event["data"].get("attributes"), dict)
        else event
    )

    if event_type in {"checkout.session.completed", "checkout.session.async_payment_succeeded"}:
        allowed = {"paid", "no_payment_required"} if event_type == "checkout.session.completed" else {"paid"}
        if data_obj.get("payment_status") not in allowed:
            return {"provisioned": False, "ignored": True, "event_type": event_type,
                    "reason": "Checkout payment is not confirmed."}

    # Avoid double-minting when both checkout.session.completed and initial invoice.paid are subscribed
    if event_type == "invoice.paid" and str(data_obj.get("billing_reason") or "") == "subscription_create":
        return {
            "provisioned": False,
            "ignored": True,
            "event_type": event_type,
            "reason": "Initial invoice already fulfilled by checkout.session.completed.",
        }

    # A mid-cycle trial adjustment can generate a paid zero-total invoice.
    # Keep discounted subscription cycles and paid plan changes eligible.
    if (
        event_type == "invoice.paid"
        and data_obj.get("billing_reason") == "subscription_update"
        and data_obj.get("amount_paid") == 0
        and data_obj.get("amount_due") == 0
        and data_obj.get("total") == 0
    ):
        return {
            "provisioned": False,
            "ignored": True,
            "event_type": event_type,
            "reason": "Zero-total subscription adjustment does not renew a license.",
        }

    subscription = _is_subscription(event_type, data_obj)
    meta = _extract_metadata(event, data_obj, subscription=subscription)
    tier = str(meta.get("tier") or data_obj.get("tier") or "").strip().lower()
    raw_seats = meta.get("seats", data_obj.get("seats"))
    raw_days = meta.get("valid_days", data_obj.get("valid_days"))
    if subscription:
        seats, valid_days = _subscription_terms(tier, raw_seats, raw_days)
    else:
        # Preserve legacy defaults for one-off orders and generic webhooks.
        if tier not in ("pro", "team", "enterprise"):
            tier = "pro"
        seats = int(raw_seats or (25 if tier == "team" else 1))
        valid_days = int(raw_days or 365)

    details = data_obj.get("customer_details")
    email = details.get("email") if isinstance(details, dict) else None
    if is_live_stripe_order(event):
        # Never route a live license to an address supplied by arbitrary metadata.
        customer_email = str(email or data_obj.get("customer_email") or "").strip()
    else:
        customer_email = str(
            email or data_obj.get("user_email") or data_obj.get("customer_email") or meta.get("email") or ""
        ).strip()
    org = str(
        meta.get("org")
        or data_obj.get("org")
        or (data_obj.get("customer_name") or "").strip()
        or (customer_email.split("@")[-1] if "@" in customer_email else "Licensed Customer")
    ).strip()

    license_key = issue_license_key(
        private_key_b64=vendor_private_key_b64,
        tier=tier,
        org=org,
        seats=seats,
        valid_days=valid_days,
    )
    return {
        "provisioned": True,
        "event_type": event_type or "direct",
        "tier": tier,
        "org": org,
        "seats": seats,
        "valid_days": valid_days,
        "customer_email": customer_email,
        "license_key": license_key,
    }


def fulfillment_cipher(vendor_private_key_b64: str) -> Fernet:
    """Encrypt retry payloads at rest without storing the vendor key in SQLite."""
    digest = hashlib.sha256(b"cachesurgeon-billing-outbox-v1:" + vendor_private_key_b64.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _is_resend_sandbox(email_from: str) -> bool:
    return "onboarding@resend.dev" in (email_from or "").lower()


def is_live_stripe_order(event: dict[str, Any]) -> bool:
    kind = str(event.get("type") or "").strip()
    return event.get("livemode") is True and (kind.startswith("checkout.session.") or kind == "invoice.paid")


def can_deliver_to_buyer(email_from: str, customer_email: str) -> bool:
    """Live orders cannot use the Resend test sender or owner-only routing."""
    return bool(email_from.strip() and customer_email.strip() and not _is_resend_sandbox(email_from))


def _build_license_email(
    provisioned: dict[str, Any],
    sandbox_owner_alert: bool,
    billing_portal_url: str = "",
) -> tuple[str, str, str]:
    """Returns (subject, text_body, html_body) for either direct customer delivery or owner alert."""
    tier_upper = str(provisioned.get("tier", "pro")).upper()
    org = str(provisioned.get("org", "Licensed Customer"))
    seats = int(provisioned.get("seats", 1))
    valid_days = int(provisioned.get("valid_days", 365))
    buyer = str(provisioned.get("customer_email") or "(no buyer email)")
    key = str(provisioned.get("license_key") or "")
    is_renewal = provisioned.get("event_type") == "invoice.paid"

    if sandbox_owner_alert:
        subject = f"[CacheSurgeon Sale] {tier_upper} key minted for {buyer}"
        text = (
            f"A Stripe payment was verified and a CacheSurgeon {tier_upper} license key was minted.\n\n"
            f"Buyer Email: {buyer}\n"
            f"Organization: {org}\n"
            f"Seats: {seats} | Valid: {valid_days} days\n\n"
            f"License Key (forward to buyer):\n{key}\n\n"
            "Once your custom domain is verified in Resend, set CACHESURGEON_EMAIL_FROM="
            "\"CacheSurgeon <licenses@yourdomain.com>\" to send this directly to buyers automatically."
        )
        html_body = (
            "<div style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;max-width:600px;color:#111827;\">"
            f"<h2 style=\"margin:0 0 12px;\">CacheSurgeon {html.escape(tier_upper)} Sale Verified</h2>"
            f"<p style=\"margin:0 0 12px;\"><strong>Buyer:</strong> {html.escape(buyer)}<br>"
            f"<strong>Org:</strong> {html.escape(org)} · <strong>Seats:</strong> {seats} · <strong>Valid:</strong> {valid_days} days</p>"
            f"<pre style=\"background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow-x:auto;font-size:13px;\">{html.escape(key)}</pre>"
            "<p style=\"color:#475569;font-size:13px;\">Forward this key to the buyer. Once your custom domain is verified in Resend, "
            "set <code>CACHESURGEON_EMAIL_FROM</code> to deliver automatically.</p></div>"
        )
        return subject, text, html_body

    action_word = "Renewed" if is_renewal else "Ready"
    portal_text = (
        f"Manage subscription & invoices: {billing_portal_url}\n" if billing_portal_url else ""
    )
    portal_html = (
        f"<p style=\"margin:14px 0 0;font-size:13px;\"><a href=\"{html.escape(billing_portal_url)}\" "
        "style=\"color:#0f766e;font-weight:600;\">Manage your subscription, payment method &amp; invoices →</a></p>"
        if billing_portal_url
        else ""
    )
    subject = f"Your CacheSurgeon {tier_upper} License Key is {action_word}"
    text = (
        f"Thank you for choosing CacheSurgeon ({tier_upper} — {org}, {seats} seat(s), valid {valid_days} days).\n\n"
        f"Your offline Ed25519 license key:\n\n{key}\n\n"
        "Open the Cockpit (http://127.0.0.1:8787), select License / Pro, paste the key and "
        "choose Activate License Key. This applies to the running gateway only.\n"
        "For persistent activation or renewal, update CACHESURGEON_LICENSE_KEY in the gateway "
        "environment and restart the process or recreate the container.\n\n"
        "Zero phone-home DRM: CacheSurgeon verifies your key 100% locally.\n"
        f"{portal_text}"
        "Docs & upgrades: https://cachesurgeon.com\n"
    )
    html_body = (
        "<div style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;max-width:600px;color:#111827;line-height:1.5;\">"
        f"<h2 style=\"margin:0 0 12px;\">Your CacheSurgeon {html.escape(tier_upper)} License Key</h2>"
        f"<p style=\"margin:0 0 14px;\">Organization: <strong>{html.escape(org)}</strong> · "
        f"Seats: <strong>{seats}</strong> · Validity: <strong>{valid_days} days</strong></p>"
        f"<pre style=\"background:#0f172a;color:#34d399;padding:16px;border-radius:8px;overflow-x:auto;font-size:13px;\">{html.escape(key)}</pre>"
        "<h3 style=\"margin:18px 0 8px;font-size:15px;\">Activate your license</h3>"
        "<ol style=\"margin:0 0 16px;padding-left:20px;\">"
        "<li>Open the Cockpit (<code>http://127.0.0.1:8787</code>), select <strong>License / Pro</strong>, "
        "paste the key and choose <strong>Activate License Key</strong>. This applies to the running gateway only.</li>"
        "<li>For persistent activation or renewal, update <code>CACHESURGEON_LICENSE_KEY</code> in the gateway "
        "environment and restart the process or recreate the container.</li>"
        "</ol>"
        "<p style=\"color:#475569;font-size:13px;\">100% offline Ed25519 verification — no telemetry or phone-home DRM required.</p>"
        f"{portal_html}"
        "</div>"
    )
    return subject, text, html_body


async def send_license_email(
    provisioned: dict[str, Any],
    *,
    resend_api_key: str,
    email_from: str,
    owner_email: str = "",
    billing_portal_url: str = "",
    idempotency_key: str = "",
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Delivers the minted Ed25519 license key via Resend (direct to buyer or owner-alert in sandbox mode)."""
    if not resend_api_key:
        return {
            "sent": False,
            "mode": "disabled",
            "reason": "CACHESURGEON_RESEND_API_KEY not configured.",
        }

    buyer_email = str(provisioned.get("customer_email") or "").strip()
    sandbox = _is_resend_sandbox(email_from)

    if sandbox:
        if not owner_email:
            return {
                "sent": False,
                "mode": "sandbox_missing_owner",
                "reason": "Set CACHESURGEON_OWNER_EMAIL for onboarding@resend.dev sandbox or verify a custom CACHESURGEON_EMAIL_FROM domain.",
            }
        recipient = owner_email
        mode = "owner_alert"
        bcc: list[str] = []
    else:
        if buyer_email:
            recipient = buyer_email
            mode = "direct_buyer"
            bcc = [owner_email] if owner_email and owner_email.lower() != buyer_email.lower() else []
        elif owner_email:
            recipient = owner_email
            mode = "owner_alert"
            bcc = []
        else:
            return {
                "sent": False,
                "mode": "missing_recipient",
                "reason": "Webhook payload had no customer email and CACHESURGEON_OWNER_EMAIL is unset.",
            }

    subject, text_body, html_body = _build_license_email(
        provisioned,
        sandbox_owner_alert=(mode == "owner_alert"),
        billing_portal_url=billing_portal_url,
    )
    payload: dict[str, Any] = {
        "from": email_from,
        "to": [recipient],
        "subject": subject,
        "text": text_body,
        "html": html_body,
    }
    if bcc:
        payload["bcc"] = bcc

    own_client = client is None
    http_client = client or httpx.AsyncClient(timeout=10.0)
    try:
        resp = await http_client.post(
            RESEND_API_URL,
            headers={
                "Authorization": f"Bearer {resend_api_key}",
                "Content-Type": "application/json",
                **({"Idempotency-Key": idempotency_key} if idempotency_key else {}),
            },
            json=payload,
        )
        if 200 <= resp.status_code < 300:
            body_json = resp.json() if resp.content else {}
            return {
                "sent": True,
                "mode": mode,
                "recipient": recipient,
                "bcc": bcc,
                "resend_id": body_json.get("id", ""),
            }
        return {
            "sent": False,
            "mode": mode,
            "recipient": recipient,
            "status_code": resp.status_code,
            "error": resp.text[:300],
        }
    except Exception as exc:
        return {
            "sent": False,
            "mode": mode,
            "recipient": recipient,
            "error": str(exc),
        }
    finally:
        if own_client:
            await http_client.aclose()
