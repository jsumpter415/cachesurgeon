"""Tests for offline Ed25519 licensing and Principal Design CSS compliance."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings
from cachesurgeon.licensing import generate_keypair, issue_license_key, verify_license_key
from cachesurgeon.proxy.server import create_app


def test_ed25519_license_issuance_verification_and_tamper_rejection(tmp_path: Path) -> None:
    priv, pub = generate_keypair()
    key = issue_license_key(priv, tier="team", org="Acme Robotics", seats=25, valid_days=365)

    valid = verify_license_key(key, pub)
    assert valid.valid is True
    assert valid.tier == "team"
    assert valid.org == "Acme Robotics"
    assert valid.seats == 25
    assert "reversible_secret_vault" in valid.features

    # Tampered signature must fail cleanly
    tampered = key[:-3] + "AAA"
    invalid = verify_license_key(tampered, pub)
    assert invalid.valid is False
    assert invalid.tier == "community"

    # Expired key must fail
    expired_key = issue_license_key(priv, tier="pro", org="Expired Co", seats=1, valid_days=-1)
    expired = verify_license_key(expired_key, pub)
    assert expired.valid is False
    assert "expired" in expired.error.lower()

    # Applying via API updates runtime tier
    app = create_app(CacheSurgeonSettings(data_dir=tmp_path / "data"))
    with TestClient(app) as client:
        resp = client.post("/api/license", json={"license_key": key, "public_key_b64": pub})
        assert resp.status_code == 200
        assert resp.json()["license"]["tier"] == "team"


def test_cockpit_ui_design_mandates() -> None:
    root = Path(__file__).resolve().parent.parent
    for folder in (root / "cachesurgeon" / "web", root / "site"):
        tokens_css = (folder / "tokens.css").read_text(encoding="utf-8")
        styles_css = (folder / "styles.css").read_text(encoding="utf-8")

        assert "oklch(" in tokens_css
        assert "clamp(" in tokens_css
        assert "prefers-reduced-motion" in styles_css
        for css in (tokens_css, styles_css):
            assert not re.search(r"font-size\s*:\s*[^;]*\dpx", css)
