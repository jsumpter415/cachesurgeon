"""Tests for SecretVault scrubbing, deterministic tokens, and reversible re-hydration."""

from __future__ import annotations

from cachesurgeon.engine.secret_vault import SecretVault


def test_secret_vault_scrubs_and_rehydrates_reversibly() -> None:
    vault = SecretVault()
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    stripe = "sk-live-" + "9876543210abcdefghijkl"
    db_url = "postgres://admin:supersecret@prod.internal:5432/billing"
    email = "cto@acme.io"

    payload = {
        "model": "gpt-4.1",
        "messages": [
            {
                "role": "user",
                "content": f"Env dump: AWS={aws} STRIPE={stripe} DB={db_url} owner={email}",
            }
        ],
    }

    scrubbed, report = vault.scrub_payload(payload, session_id="sec1", mode="reversible", redact_pii=True)
    outbound_text = scrubbed["messages"][0]["content"]

    assert report.count == 4
    assert aws not in outbound_text
    assert stripe not in outbound_text
    assert db_url not in outbound_text
    assert email not in outbound_text
    assert "__CS_AWS_ACCESS_KEY_" in outbound_text

    # Re-hydration restores tokens back for authorized local tool execution
    restored = vault.rehydrate_text(outbound_text, session_id="sec1")
    assert aws in restored
    assert stripe in restored
    assert db_url in restored
    assert email in restored


def test_strict_redact_mode_prevents_rehydration() -> None:
    vault = SecretVault()
    secret = "ghp_" + "1234567890abcdefghijklmnop"
    payload = {"messages": [{"role": "user", "content": f"token={secret}"}]}

    scrubbed, report = vault.scrub_payload(payload, session_id="strict1", mode="redact")
    assert report.count == 1
    redacted_text = scrubbed["messages"][0]["content"]
    assert secret not in redacted_text
    assert vault.rehydrate_text(redacted_text, session_id="strict1") == redacted_text
