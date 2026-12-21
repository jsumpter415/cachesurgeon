"""Offline Ed25519 signed license key engine for open-core Pro / Team / Enterprise tiers.

License format: ``CS-<TIER>-<base64url(payload_json)>.<base64url(ed25519_sig)>``
Zero phone-home DRM required—organizations can run fully air-gapped on-premise.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

TIER_FEATURES: dict[str, list[str]] = {
    "community": [
        "prefix_surgeon",
        "prefix_xray",
        "secret_redaction_basic",
        "loop_warning",
        "local_ollama_turbo",
    ],
    "pro": [
        "prefix_surgeon",
        "prefix_xray",
        "secret_redaction_basic",
        "reversible_secret_vault",
        "loop_pivot_and_trip",
        "smart_cascade_routing",
        "executive_roi_receipt",
        "local_ollama_turbo",
    ],
    "team": [
        "prefix_surgeon",
        "prefix_xray",
        "secret_redaction_basic",
        "reversible_secret_vault",
        "loop_pivot_and_trip",
        "smart_cascade_routing",
        "executive_roi_receipt",
        "multi_workspace_budgets",
        "custom_org_dlp",
        "local_ollama_turbo",
    ],
    "enterprise": [
        "prefix_surgeon",
        "prefix_xray",
        "secret_redaction_basic",
        "reversible_secret_vault",
        "loop_pivot_and_trip",
        "smart_cascade_routing",
        "executive_roi_receipt",
        "multi_workspace_budgets",
        "custom_org_dlp",
        "airgapped_onprem_sso",
        "local_ollama_turbo",
    ],
}

# Official CacheSurgeon vendor Ed25519 verification public key (override via CACHESURGEON_PUBLIC_KEY_B64 for custom builds)
DEFAULT_PUBLIC_KEY_B64 = "JhtQ8MTio92uobkjRSUEK0isutRzvcq46Sr3UF6sKL0"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


@dataclass
class LicenseStatus:
    valid: bool
    tier: str = "community"
    org: str = "Community Edition"
    seats: int = 1
    expires_at: str | None = None
    features: list[str] = field(default_factory=lambda: list(TIER_FEATURES["community"]))
    error: str = ""

    def current(self) -> LicenseStatus:
        """Recheck expiry of a previously verified status without keeping the submitted key."""
        if not self.valid or (self.tier == "community" and self.expires_at is None):
            return self
        try:
            return _expired_status(self.expires_at or "", self.org) or self
        except ValueError:
            return LicenseStatus(valid=False, error="Invalid license expiry.")


def _expired_status(exp_str: str, org: str) -> LicenseStatus | None:
    exp_dt = datetime.strptime(exp_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > exp_dt:
        return LicenseStatus(valid=False, org=org, expires_at=exp_str, error="License key has expired.")
    return None


def generate_keypair() -> tuple[str, str]:
    """Generates a fresh Ed25519 (private_b64, public_b64) vendor signing keypair."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return _b64e(priv_raw), _b64e(pub_raw)


def issue_license_key(
    private_key_b64: str,
    tier: str,
    org: str,
    seats: int = 5,
    valid_days: int = 365,
) -> str:
    """Signs a CacheSurgeon customer license key using the vendor Ed25519 private key."""
    norm_tier = tier.strip().lower()
    if norm_tier not in TIER_FEATURES:
        raise ValueError(f"Unsupported tier: {tier}. Expected one of {list(TIER_FEATURES)}")
    priv = Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64))
    now = datetime.now(timezone.utc)
    payload = {
        "tier": norm_tier,
        "org": org.strip() or "Licensed Organization",
        "seats": max(1, int(seats)),
        "iat": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "exp": (now + timedelta(days=valid_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = priv.sign(payload_bytes)
    return f"CS-{norm_tier.upper()}-{_b64e(payload_bytes)}.{_b64e(sig)}"


def verify_license_key(license_key: str, public_key_b64: str = "") -> LicenseStatus:
    """Verifies an offline Ed25519 CacheSurgeon license key."""
    cleaned = (license_key or "").strip()
    if not cleaned:
        return LicenseStatus(valid=True, tier="community")
    effective_pub = (public_key_b64 or DEFAULT_PUBLIC_KEY_B64).strip()
    if not effective_pub:
        return LicenseStatus(
            valid=False,
            tier="community",
            error="No verification public key configured (set CACHESURGEON_PUBLIC_KEY_B64).",
        )
    try:
        parts = cleaned.split("-", 2)
        if len(parts) != 3 or parts[0] != "CS" or "." not in parts[2]:
            raise ValueError("Malformed CacheSurgeon license format.")
        payload_b64, sig_b64 = parts[2].split(".", 1)
        payload_bytes = _b64d(payload_b64)
        sig_bytes = _b64d(sig_b64)

        pub = Ed25519PublicKey.from_public_bytes(_b64d(effective_pub))
        pub.verify(sig_bytes, payload_bytes)

        data = json.loads(payload_bytes.decode("utf-8"))
        exp_str = str(data.get("exp", ""))
        expired = _expired_status(exp_str, str(data.get("org", "")))
        if expired is not None:
            return expired

        tier = str(data.get("tier", "community")).lower()
        return LicenseStatus(
            valid=True,
            tier=tier,
            org=str(data.get("org", "Licensed Organization")),
            seats=int(data.get("seats", 1)),
            expires_at=exp_str,
            features=list(TIER_FEATURES.get(tier, TIER_FEATURES["community"])),
        )
    except (InvalidSignature, ValueError, KeyError, json.JSONDecodeError) as exc:
        return LicenseStatus(
            valid=False,
            tier="community",
            error=f"Invalid license key: {exc}",
        )
