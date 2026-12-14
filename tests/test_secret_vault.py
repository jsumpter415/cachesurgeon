"""Tests for SecretVault scrubbing, deterministic tokens, and reversible re-hydration."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from urllib.parse import quote

import pytest

from cachesurgeon.engine import (
    CircuitBreaker,
    PrefixSurgeon,
    SecretVault,
    StreamRehydrator,
    ToolCallFirewall,
)
from cachesurgeon.engine.secret_vault import (
    _CLEAN_CACHE_MAX_ENTRIES,
    _CLEAN_CACHE_MIN_LEN,
    _MIN_MATCH_LEN,
    PII_PATTERNS,
    SECRET_PATTERNS,
    SecretFinding,
    _VAULT_TOKEN_RE,
)
from cachesurgeon.sentinel.verifier import SentinelVerifier, verify_sentinel_receipt
from cachesurgeon.storage.ledger import TelemetryLedger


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


def test_secret_vault_prefilters_and_copy_on_write_preserve_input() -> None:
    vault = SecretVault()
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeybody\n-----END RSA PRIVATE KEY-----"
    aws_asia = "ASIA" + "IOSFODNN7EXAMPLE"
    openai_key = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz1234"
    google_key = "AIza" + "SyDaGmWKa4JsXZ-HjUFqISspk0123456789"
    gh_pat = "github_pat_" + "1234567890abcdefghijklmnop"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    slack = "xoxb-" + "123456789012-abcdef0123456789"
    ssn = "123-45-6789"
    short_email = "a@b.co"
    plus_email = "ops+alerts@prod.example.org"

    original_text = "\n".join(
        [
            "@dataclass",
            "https://docs.example.com/api-reference",
            pem,
            aws_asia,
            openai_key,
            google_key,
            gh_pat,
            jwt,
            slack,
            f"ssn={ssn}",
            f"mail={short_email} {plus_email}",
        ]
    )
    payload = {
        "model": "claude-sonnet-4",
        "tools": [{"type": "function", "function": {"name": "read_file"}}],
        "messages": [
            {"role": "system", "content": "Clean system prompt with @decorator and --flag."},
            {"role": "user", "content": original_text},
        ],
    }

    scrubbed, report = vault.scrub_payload(payload, session_id="all-patterns", mode="reversible", redact_pii=True)

    # Original payload must remain completely untouched (copy-on-write safety)
    assert payload["messages"][1]["content"] == original_text
    assert scrubbed is not payload
    # Clean sibling message and tools are shared without needless copying
    assert scrubbed["messages"][0] is payload["messages"][0]
    assert scrubbed["tools"] is payload["tools"]

    out = scrubbed["messages"][1]["content"]
    for secret in (pem, aws_asia, openai_key, google_key, gh_pat, jwt, slack, ssn, short_email, plus_email):
        assert secret not in out
    assert "@dataclass" in out
    assert "https://docs.example.com/api-reference" in out
    assert report.count == 10
    assert vault.rehydrate_text(out, session_id="all-patterns") == original_text


def test_secret_vault_clean_digest_cache_respects_redact_pii_toggle() -> None:
    vault = SecretVault()
    # Long string (>= 64 chars) containing PII (email + SSN) but zero credentials
    pii_text = (
        "Incident handoff notes for production deployment review: "
        "contact oncall@example.org or verify SSN 123-45-6789 before rollout."
    )
    payload = {"messages": [{"role": "user", "content": pii_text}]}

    # First pass with redact_pii=False: clean of secrets, cached only in secrets-only cache
    scrubbed_no_pii, rep_no_pii = vault.scrub_payload(payload, session_id="pii-toggle", redact_pii=False)
    assert rep_no_pii.count == 0
    assert scrubbed_no_pii is not payload
    assert scrubbed_no_pii["messages"] is payload["messages"]

    # Second pass with redact_pii=True MUST still detect and redact both PII items
    scrubbed_with_pii, rep_with_pii = vault.scrub_payload(payload, session_id="pii-toggle", redact_pii=True)
    assert rep_with_pii.count == 2
    assert "oncall@example.org" not in scrubbed_with_pii["messages"][0]["content"]
    assert "123-45-6789" not in scrubbed_with_pii["messages"][0]["content"]


def test_secret_vault_dry_run_and_session_isolation_on_clean_cache() -> None:
    vault = SecretVault()
    clean_text = "Clean engineering prompt discussing architecture and caching invariants." * 2
    payload = {"model": "claude-sonnet-4", "messages": [{"role": "user", "content": clean_text}]}

    # dry_run=True must not mutate clean-digest caches
    out_dry, rep_dry = vault.scrub_payload(payload, session_id="sess-a", dry_run=True)
    assert rep_dry.count == 0
    assert out_dry is not payload
    assert len(vault._clean_digests_all) == 0
    assert len(vault._clean_digests_secrets) == 0

    # Live call populates clean cache scoped to sess-a only (not sess-b)
    out_live, _ = vault.scrub_payload(payload, session_id="sess-a", dry_run=False)
    out_live["model"] = "mutated-model"
    assert payload["model"] == "claude-sonnet-4"
    assert len(vault._clean_digests_all) == 1
    assert vault._is_known_clean(vault._clean_digest("sess-a", clean_text), redact_pii=True)
    assert not vault._is_known_clean(vault._clean_digest("sess-b", clean_text), redact_pii=True)


def test_secret_vault_prefilter_boundaries_encodings_and_all_18_patterns() -> None:
    """Every fast-path bailout (min len, prefilter, boundary, nested JSON/escapes/URLs) has zero false negatives."""
    # Exact length boundaries around _MIN_MATCH_LEN (6) and _CLEAN_CACHE_MIN_LEN (64)
    vault = SecretVault()
    assert _MIN_MATCH_LEN == 6
    assert vault.scrub_text("a@b.c", "len-5", redact_pii=True) == "a@b.c"
    assert vault.scrub_text("a@b.cd", "len-6", redact_pii=True) != "a@b.cd"

    s63 = ("x" * 51) + " 123-45-6789"
    s64 = ("x" * 52) + " 123-45-6789"
    assert len(s63) == _CLEAN_CACHE_MIN_LEN - 1
    assert len(s64) == _CLEAN_CACHE_MIN_LEN
    assert "123-45-6789" not in vault.scrub_text(s63, "len-63", redact_pii=True)
    assert "123-45-6789" not in vault.scrub_text(s64, "len-64", redact_pii=True)

    # All 18 built-in pattern families at minimum valid lengths & tricky boundaries
    samples = [
        ("pem_private_key", "-----BEGIN PRIVATE KEY-----\nA\n-----END PRIVATE KEY-----"),
        ("aws_access_key", "AKIA" + "0123456789ABCDEF"),
        ("aws_access_key", "ASIA" + "0123456789ABCDEF"),
        ("anthropic_key", "sk-ant-" + "a" * 20),
        ("stripe_key", "sk_live_" + "a" * 20),
        ("stripe_key", "rk_test_" + "b" * 20),
        ("stripe_key", "whsec_" + "c" * 24),
        ("openai_or_stripe_key", "sk-" + "d" * 20),
        ("google_api_key", "AIza" + "e" * 35),
        ("github_token", "ghp_" + "f" * 20),
        ("github_token", "ghr_" + "g" * 20),
        ("github_token", "github_pat_" + "h" * 24),
        ("gitlab_token", "glpat-" + "i" * 20),
        ("resend_api_key", "re_" + "A1" + "j" * 22),
        ("pypi_token", "pypi-AgEI" + "k" * 50),
        ("npm_token", "npm_" + "m" * 36),
        ("huggingface_token", "hf_" + "n" * 30),
        ("sendgrid_key", "SG." + "o" * 22 + "." + "p" * 43),
        ("jwt_token", "eyJ" + "q" * 10 + ".eyJ" + "r" * 10 + "." + "s" * 10),
        ("database_url", "postgresql://u:p@db.internal:5432/app"),
        ("database_url", "mongodb+srv://u:p@cluster.example.net/db"),
        ("slack_token", "xoxb-" + "0123456789abcdef"),
        ("ssn", "123-45-6789"),
        ("ssn", "\u0661\u0662\u0663-\u0664\u0665-\u0666\u0667\u0668\u0669"),  # Unicode Arabic-Indic digits
        ("email", "a@b.cd"),
    ]

    for idx, (cat, secret) in enumerate(samples):
        sid = f"bnd-{idx}"
        # Plain, escaped JSON string, URL query param, and nested JSON structure
        url_wrapped = f"https://example.com/cb?k={secret}&next=/{quote('home')}"
        escaped_json = json.dumps({"nested": {"secret": secret, "note": "line1\nline2\"quoted\""}}, ensure_ascii=False)
        payload = {
            "messages": [
                {"role": "user", "content": f"prefix\t{secret};"},
                {"role": "user", "content": [{"type": "text", "text": url_wrapped}]},
                {"role": "user", "content": escaped_json},
            ]
        }
        scrubbed, rep = vault.scrub_payload(payload, session_id=sid, mode="reversible", redact_pii=True)
        assert rep.count == 3, f"Expected 3 matches for {cat}, got {rep.count}"
        assert cat in rep.categories
        for msg in scrubbed["messages"]:
            assert secret not in json.dumps(msg)


def test_secret_vault_clean_digest_cache_rule_version_and_eviction(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rule changes invalidate stale clean digests, custom short rules bypass _MIN_MATCH_LEN, and LRU stays bounded."""
    vault = SecretVault()
    custom_secret = "TOK99"
    clean_enough_before = ("Architecture design review notes without built-in tokens: " + custom_secret + " " * 20)
    assert len(clean_enough_before) >= _CLEAN_CACHE_MIN_LEN

    # 1. Populate clean cache under built-in rules
    out1, rep1 = vault.scrub_payload(
        {"messages": [{"role": "user", "content": clean_enough_before}]},
        session_id="rule-edit",
        redact_pii=True,
    )
    assert rep1.count == 0
    assert out1["messages"][0]["content"] == clean_enough_before

    # 2. Add a custom short pattern dynamically; stale clean-digest entry MUST NOT mask it,
    # and _MIN_MATCH_LEN must be bypassed so a 5-char custom token is also caught.
    monkeypatch.setattr(
        "cachesurgeon.engine.secret_vault.SECRET_PATTERNS",
        [*SECRET_PATTERNS, ("custom_short", re.compile(r"\bTOK\d{2}\b"))],
    )
    out2, rep2 = vault.scrub_payload(
        {"messages": [{"role": "user", "content": clean_enough_before}]},
        session_id="rule-edit",
        redact_pii=True,
    )
    assert rep2.count == 1
    assert rep2.categories == ["custom_short"]
    assert custom_secret not in out2["messages"][0]["content"]

    short_out, short_rep = vault.scrub_payload(
        {"messages": [{"role": "user", "content": custom_secret}]},
        session_id="rule-edit-short",
        redact_pii=False,
    )
    assert short_rep.count == 1
    assert short_out["messages"][0]["content"] != custom_secret

    # 3. Restore rules and verify clear_session invalidates clean cache for that session
    monkeypatch.undo()
    vault.clear_session("rule-edit")
    clean_64 = "Clean architecture context for session invalidation testing." * 2
    vault.scrub_payload({"messages": [{"role": "user", "content": clean_64}]}, session_id="inv")
    d_before = vault._clean_digest("inv", clean_64)
    assert vault._is_known_clean(d_before, redact_pii=True)
    vault.clear_session("inv")
    d_after = vault._clean_digest("inv", clean_64)
    assert d_after != d_before
    assert not vault._is_known_clean(d_after, redact_pii=True)

    # 4. Bounded LRU eviction & zero-plaintext invariant
    for i in range(_CLEAN_CACHE_MAX_ENTRIES + 200):
        txt = f"Clean bounded LRU test payload number {i:05d} with padding for cache threshold."
        vault.scrub_text(txt, session_id="lru-stress", redact_pii=True)
    assert len(vault._clean_digests_all) == _CLEAN_CACHE_MAX_ENTRIES
    for k, v in vault._clean_digests_all.items():
        assert isinstance(k, bytes) and len(k) == 16
        assert v is None


def test_secret_vault_cow_pipeline_isolation_and_oracle_differential(tmp_path: Path) -> None:
    """Downstream pipeline stages never mutate caller's raw_payload and output matches unprefiltered oracle."""
    secret = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx1234"
    email = "secops@example.org"
    raw_payload = {
        "model": "claude-sonnet-4",
        "tools": [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}],
        "messages": [
            {"role": "system", "content": "System prompt at 2026-12-14T12:00:00Z"},
            {"role": "user", "content": f"Check {secret} and {email}"},
        ],
    }
    snapshot_before = copy.deepcopy(raw_payload)

    vault = SecretVault()
    breaker = CircuitBreaker()
    surgeon = PrefixSurgeon()
    firewall = ToolCallFirewall()

    scrubbed, rep = vault.scrub_payload(raw_payload, session_id="cow-pipe", mode="reversible", redact_pii=True)
    checked, _ = breaker.evaluate(scrubbed, session_id="cow-pipe", loop_session_id="cow-pipe")
    healed, heal_rep = surgeon.heal(checked, provider="anthropic", session_id="cow-pipe")
    _, fw_rep = firewall.inspect_response(
        {"choices": [{"message": {"role": "assistant", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\": \"README.md\"}"}}]}}]},
        provider="openai",
        mode="block",
    )

    assert raw_payload == snapshot_before
    assert rep.count == 2
    assert secret not in json.dumps(healed)
    assert email not in json.dumps(healed)
    assert fw_rep.blocked_count == 0

    # Differential test against unprefiltered copy.deepcopy reference oracle
    vault_fast = SecretVault()
    vault_oracle = SecretVault()
    vault_oracle._instance_salt = vault_fast._instance_salt

    corpus = [
        {"model": "gpt-4.1", "messages": [{"role": "user", "content": "short"}]},
        {"model": "gpt-4.1", "messages": [{"role": "user", "content": "@dataclass\nhttps://example.com\n--flag"}]},
        {"model": "claude-sonnet-4", "system": "a@b.cd", "messages": [{"role": "user", "content": "ghp_" + "A" * 20}]},
        {
            "model": "gpt-4.1",
            "instructions": json.dumps({"token": "AIza" + "B" * 35, "ssn": "123-45-6789"}),
            "input": [{"role": "user", "content": "postgres://u:p@h:5432/d and __CS_CUSTOM_01__"}],
        },
    ]

    def oracle_scrub(v: SecretVault, p: dict, sid: str, mode: str, redact_pii: bool) -> tuple[dict, list[SecretFinding]]:
        out = copy.deepcopy(p)
        patterns = list(SECRET_PATTERNS) + (list(PII_PATTERNS) if redact_pii else [])
        findings: list[SecretFinding] = []

        def walk(node):
            if isinstance(node, str):
                s = node
                for cat, pat in patterns:
                    def rep_fn(m: re.Match[str], c: str = cat) -> str:
                        val = m.group(0)
                        if _VAULT_TOKEN_RE.fullmatch(val):
                            return val
                        tok = v._mint_token(sid, c, val)
                        findings.append(SecretFinding(c, tok, __import__("hashlib").sha256(val.encode("utf-8")).hexdigest()[:12]))
                        return tok
                    s = pat.sub(rep_fn, s)
                return s
            if isinstance(node, list):
                return [walk(x) for x in node]
            if isinstance(node, dict):
                return {k: (val if k in {"role", "type", "model", "name", "id", "tool_call_id", "call_id", "status", "encrypted_content", "signature"} else walk(val)) for k, val in node.items()}
            return node

        for field in ("messages", "system", "input", "instructions"):
            if field in out:
                out[field] = walk(out[field])
        if mode == "redact":
            v._token_to_raw.pop(sid, None)
        return out, findings

    for idx, p in enumerate(corpus):
        for redact_pii in (False, True):
            sid = f"diff-{idx}-{redact_pii}"
            fast_out, fast_rep = vault_fast.scrub_payload(p, session_id=sid, mode="reversible", redact_pii=redact_pii)
            ref_out, ref_findings = oracle_scrub(vault_oracle, p, sid, "reversible", redact_pii)
            assert json.dumps(fast_out, sort_keys=True) == json.dumps(ref_out, sort_keys=True)
            assert fast_rep.findings == ref_findings

    # Ed25519 receipt determinism check across repeated invocations
    ledger = TelemetryLedger(db_path=str(tmp_path / "ledger.db"))
    verifier = SentinelVerifier(ledger=ledger, data_dir=tmp_path)
    tools = [{"type": "function", "function": {"name": "read_file"}}]
    r1 = verifier.request_receipt("cow-pipe", heal_rep.healed_prefix_hash, tools)
    r2 = verifier.request_receipt("cow-pipe", heal_rep.healed_prefix_hash, tools)
    ok1, p1 = verify_sentinel_receipt(r1, verifier.public_key_b64)
    ok2, p2 = verify_sentinel_receipt(r2, verifier.public_key_b64)
    assert ok1 is True and ok2 is True
    assert p1["prefix_hash"] == p2["prefix_hash"]
    assert p1["tools_sha256"] == p2["tools_sha256"]
