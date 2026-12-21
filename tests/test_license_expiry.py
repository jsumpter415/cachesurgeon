"""A long-running gateway must expire its cached license without another activation."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings
from cachesurgeon.licensing import keys
from cachesurgeon.proxy.server import create_app


@pytest.mark.parametrize("source, days", [("startup", 35), ("activation", 7)])
def test_metrics_refreshes_expired_license(tmp_path, monkeypatch, source, days):
    now = datetime(2030, 1, 1, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    monkeypatch.setattr(keys, "datetime", Clock)
    private, public = keys.generate_keypair()
    token = keys.issue_license_key(private, tier="team", org="Test", seats=25, valid_days=days)
    monkeypatch.setenv("CACHESURGEON_PUBLIC_KEY_B64", public)
    cfg = CacheSurgeonSettings(data_dir=tmp_path, license_key=token if source == "startup" else "")
    with TestClient(create_app(cfg)) as client:
        def status():
            result = client.get("/api/metrics")
            assert result.status_code == 200
            return result.json()["license"]

        if source == "activation":
            assert status()["tier"] == "community"
            assert client.post("/api/license", json={"license_key": token}).status_code == 200

        now += timedelta(days=days)
        assert status()["tier"] == "team"  # The verifier allows the exact expiry instant.
        assert "Tier: TEAM" in client.get("/api/receipt").text
        now += timedelta(microseconds=1)
        expired = status()
        assert expired == vars(keys.verify_license_key(token, public))
        assert not expired["valid"] and expired["tier"] == "community"
        assert status() == expired
        assert "Tier: COMMUNITY" in client.get("/api/receipt").text

        renewed = keys.issue_license_key(private, tier="team", org="Test", seats=25, valid_days=35)
        assert client.post("/api/license", json={"license_key": renewed}).status_code == 200
        assert status()["valid"] and status()["tier"] == "team"
