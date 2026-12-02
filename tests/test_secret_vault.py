"""Tests for SecretVault scrubbing, deterministic tokens, and reversible re-hydration."""

from __future__ import annotations

from cachesurgeon.engine.secret_vault import SecretVault, StreamRehydrator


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


def test_secret_vault_detects_real_stripe_anthropic_and_prefixed_families() -> None:
    vault = SecretVault()
    samples = [
        ("anthropic_key", "sk-ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
        ("stripe_key", "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"),
        ("stripe_key", "sk_test_" + "51AbCdEfGhIjKlMnOpQrStUvWx"),
        ("stripe_key", "rk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"),
        ("stripe_key", "whsec_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123"),
        ("resend_api_key", "re_" + "Ab12Cd34_56Ef78Gh90Ij12Kl34Mn"),
        ("pypi_token", "pypi-AgEI" + "cHlwaS5vcmcCJDEyMzQ1Njc4LTkwYWItY2RlZi0xMjM0LTU2Nzg5MGFiY2RlZg"),
        ("npm_token", "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
        ("huggingface_token", "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"),
        ("gitlab_token", "glpat-" + "AbCdEfGhIjKlMnOpQrStUvWx"),
        ("sendgrid_key", "SG." + "AbCdEfGhIjKlMnOpQrStUv" + "." + "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"),
    ]
    for idx, (expected_cat, value) in enumerate(samples):
        sid = f"fam-{idx}"
        scrubbed, report = vault.scrub_payload(
            {"messages": [{"role": "user", "content": f"export KEY={value}"}]},
            session_id=sid,
            mode="reversible",
            redact_pii=False,
        )
        out = scrubbed["messages"][0]["content"]
        assert value not in out, f"Failed to redact {expected_cat}"
        assert report.count == 1
        assert report.categories == [expected_cat]
        # Verify reversible streaming rehydration across 3-char chunks
        rehydrator = StreamRehydrator(vault, session_id=sid)
        restored = "".join(rehydrator.feed(out[i : i + 3]) for i in range(0, len(out), 3))
        restored += rehydrator.flush()
        assert restored == f"export KEY={value}"


def test_secret_vault_zero_false_positives_on_benign_developer_code() -> None:
    vault = SecretVault()
    benign_snippets = [
        "token_hash = hashlib.sha256(b'hello').hexdigest()",
        "KEY_FINGERPRINT = 'a1b2c3d4e5f67890abcdef1234567890'",
        "re_compile_pattern_for_long_identifier_matching = re.compile(r'^foo$')",
        "re_test_webhook_placeholder_name_string = 'ok'",
        "hf_model_cache_directory_path_for_local_testing = '/tmp/models'",
        "npm_package_version_override_for_build_pipeline = '1.2.3'",
        "sk_internal_helper_function_name_for_layout = True",
        "def verify_token_sha256(digest: str) -> bool: return len(digest) == 64",
        "url = 'https://api.example.com/v1/items/12345?sort=asc'",
    ]
    for snippet in benign_snippets:
        scrubbed, report = vault.scrub_payload(
            {"messages": [{"role": "user", "content": snippet}]},
            session_id="benign",
            mode="reversible",
            redact_pii=True,
        )
        assert report.count == 0, f"Unexpected false positive on: {snippet}"
        assert scrubbed["messages"][0]["content"] == snippet
