"""Static and API contract tests for Cockpit UI PBI fixes (app.js)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy
from cachesurgeon.proxy.server import create_app

ROOT = Path(__file__).resolve().parent.parent
APP_JS_PATH = ROOT / "cachesurgeon" / "web" / "app.js"
INDEX_HTML_PATH = ROOT / "cachesurgeon" / "web" / "index.html"


def _read_app_js() -> str:
    return APP_JS_PATH.read_text(encoding="utf-8")


def _extract_block(src: str, start_marker: str, end_marker: str) -> str:
    start = src.index(start_marker)
    end = src.index(end_marker, start)
    return src[start:end]


def test_app_js_dom_ids_exist_in_index_html() -> None:
    app_js = _read_app_js()
    index_html = INDEX_HTML_PATH.read_text(encoding="utf-8")

    js_ids = set(re.findall(r'document\.getElementById\("([^"]+)"\)', app_js))
    html_ids = set(re.findall(r'id="([^"]+)"', index_html))
    missing = sorted(js_ids - html_ids)
    assert missing == [], f"DOM IDs referenced in app.js missing from index.html: {missing}"


def test_app_js_valid_javascript_syntax_if_node_available() -> None:
    node = shutil.which("node")
    if not node:
        return
    proc = subprocess.run(
        [node, "--check", str(APP_JS_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"node --check failed:\n{proc.stderr}"


def test_policy_form_spreads_snapshot_and_handles_http_errors() -> None:
    app_js = _read_app_js()
    block = _extract_block(
        app_js,
        'els.policyForm.addEventListener("submit"',
        'els.connectBtn.addEventListener("click"',
    )

    assert "...(state.snapshot?.policy || {})" in block
    for forbidden in (
        "circuit_breaker_enabled:",
        "cheap_cascade_model:",
        "local_fallback_model:",
        "local_speed_mode:",
    ):
        assert forbidden not in block, f"Hardcoded policy field must not be in submit handler: {forbidden}"

    assert "try {" in block and "catch" in block
    assert "if (!res.ok)" in block
    assert "openAuthDialogIfNeeded(res.status)" in block
    assert "ERR ${res.status}" in block
    assert "state.policyDirty = false;" in block
    assert "forcePolicySync: true" in block


def test_selected_session_tracked_and_verify_chain_guards_null_session() -> None:
    app_js = _read_app_js()
    state_block = _extract_block(app_js, "const state = {", "const els = {")
    assert "selectedSession: null," in state_block
    assert "policyDirty: false," in state_block
    assert "sentinelFetchSeq: 0," in state_block

    render_block = _extract_block(app_js, "function renderSnapshot(", "/* --- Sentinel Shield")
    assert "state.selectedSession = null;" in render_block
    assert "state.selectedSession = selectedObj?.session_id || null;" in render_block

    verify_block = _extract_block(app_js, "if (bbVerifyBtn)", "if (els.policyForm)")
    assert "if (!state.selectedSession)" in verify_block
    assert '"SELECT SESSION"' in verify_block
    assert '|| "default"' not in verify_block
    assert "encodeURIComponent(state.selectedSession)" in verify_block


def test_blackbox_and_license_handlers_check_res_ok_before_json_and_sync_snapshot() -> None:
    app_js = _read_app_js()

    # Shared BlackBox HTTP error helper
    err_helper = _extract_block(app_js, "async function handleBlackBoxHttpError(", "if (bbSimBtn)")
    assert "openAuthDialogIfNeeded(res.status)" in err_helper
    assert "readErrorPayload(res)" in err_helper
    assert "HTTP ${res.status}" in err_helper
    assert "TAMPERED" not in err_helper
    assert "bbTurns" not in err_helper
    assert "bbBenignFp" not in err_helper
    assert "bbThreats" not in err_helper

    # All 4 BlackBox handlers check !res.ok BEFORE res.json()
    bb_markers = [
        ("if (bbSimBtn)", "if (bbAutoBtn)"),
        ("if (bbAutoBtn)", "if (bbRollbackBtn)"),
        ("if (bbRollbackBtn)", "if (bbVerifyBtn)"),
        ("if (bbVerifyBtn)", "if (els.policyForm)"),
    ]
    for start_m, end_m in bb_markers:
        block = _extract_block(app_js, start_m, end_m)
        ok_pos = block.index("if (!res.ok)")
        json_pos = block.index("await res.json()")
        assert ok_pos < json_pos, f"{start_m} must check !res.ok before await res.json()"
        assert "handleBlackBoxHttpError(res)" in block

    # Autopilot and Rollback hydrate snapshot and verification when present
    for start_m, end_m in (
        ("if (bbAutoBtn)", "if (bbRollbackBtn)"),
        ("if (bbRollbackBtn)", "if (bbVerifyBtn)"),
    ):
        block = _extract_block(app_js, start_m, end_m)
        assert "if (data.snapshot) renderSnapshot(data.snapshot," in block
        assert "if (data.verification) renderVerifierResult(data.verification, data.node_public_key);" in block

    # License form checks !res.ok before res.json() and handles 401
    lic_block = _extract_block(
        app_js,
        'els.licenseForm.addEventListener("submit"',
        "if (els.authForm)",
    )
    assert lic_block.index("if (!res.ok)") < lic_block.index("await res.json()")
    assert "openAuthDialogIfNeeded(res.status)" in lic_block
    assert "readErrorPayload(res)" in lic_block
    assert "try {" in lic_block and "catch" in lic_block


def test_hydration_safety_policy_dirty_sentinel_seq_and_row_selection() -> None:
    app_js = _read_app_js()

    # 1. policyDirty tracking and focus/dirty guard in renderSnapshot
    render_block = _extract_block(app_js, "function renderSnapshot(", "/* --- Sentinel Shield")
    assert "els.policyForm.contains(document.activeElement)" in render_block
    assert "!state.policyDirty" in render_block

    dirty_block = _extract_block(app_js, "if (els.policyForm)", 'els.policyForm.addEventListener("submit"')
    assert 'els.policyForm.addEventListener("input"' in dirty_block
    assert 'els.policyForm.addEventListener("change"' in dirty_block
    assert "state.policyDirty = true;" in dirty_block

    # 2. Monotonic sentinelFetchSeq in fetchSentinelDetails & fetchSentinelAll
    for fn_start, fn_end in (
        ("async function fetchSentinelDetails()", "async function fetchSentinelAll()"),
        ("async function fetchSentinelAll()", "function scheduleSentinelDetailsRefresh()"),
    ):
        fn_block = _extract_block(app_js, fn_start, fn_end)
        assert "const seq = ++state.sentinelFetchSeq;" in fn_block
        guard_pos = fn_block.index("if (seq !== state.sentinelFetchSeq) return;")
        render_pos = fn_block.index("renderSentinel")
        assert guard_pos < render_pos, f"{fn_start} must discard stale responses before DOM render"

    # 3. Row selection updates .is-selected + state.selectedSession + renderXray without full renderSnapshot
    select_fn = _extract_block(app_js, "function selectRequestRow(", "function bindEvents()")
    assert "state.selectedSession = selectedObj.session_id || null;" in select_fn
    assert '.classList.toggle("is-selected"' in select_fn
    assert "renderXray(selectedObj);" in select_fn
    assert "renderSnapshot(" not in select_fn

    row_events = _extract_block(
        app_js,
        'els.requestsBody.addEventListener("click"',
        'els.simulateBtn.addEventListener("click"',
    )
    assert row_events.count("selectRequestRow(") == 2
    assert "renderSnapshot(" not in row_events


def test_api_policy_spread_preserves_all_non_ui_fields(tmp_path: Path) -> None:
    custom_policy = GuardrailPolicy(
        circuit_breaker_enabled=False,
        cheap_cascade_model="custom-cheap-v2",
        local_fallback_model="llama3.2:latest",
        local_speed_mode="balanced",
        sentinel_enabled=False,
        rug_pull_mode="audit",
        sentinel_auto_repin_benign=False,
        provenance_guard_mode="audit",
        governance_profile="regulated_enterprise",
        failover_on_refusal=False,
        refusal_fallback_model="claude-3-5-sonnet",
        autopilot_enabled=True,
    )
    settings = CacheSurgeonSettings(data_dir=tmp_path / "data", policy=custom_policy)
    app = create_app(settings)

    with TestClient(app) as client:
        snap = client.get("/api/metrics").json()
        # Simulate app.js spreading state.snapshot.policy and overriding only the 9 UI controls
        payload = {
            **snap["policy"],
            "prefix_surgeon_enabled": True,
            "relocate_timestamps": True,
            "inject_anthropic_cache_control": True,
            "ttl_warmer_enabled": False,
            "secret_vault_mode": "reversible",
            "redact_pii": True,
            "tool_firewall_mode": "block",
            "breaker_action": "pivot",
            "loop_repeat_threshold": 4,
            "max_session_usd": 7.5,
            "cascade_mode": "auto",
        }
        resp = client.post("/api/policies", json=payload)
        assert resp.status_code == 200
        saved = resp.json()["policy"]

        # UI-edited fields updated
        assert saved["loop_repeat_threshold"] == 4
        assert saved["max_session_usd"] == 7.5
        assert saved["ttl_warmer_enabled"] is False

        # All 12 non-UI fields preserved
        assert saved["circuit_breaker_enabled"] is False
        assert saved["cheap_cascade_model"] == "custom-cheap-v2"
        assert saved["local_fallback_model"] == "llama3.2:latest"
        assert saved["local_speed_mode"] == "balanced"
        assert saved["sentinel_enabled"] is False
        assert saved["rug_pull_mode"] == "audit"
        assert saved["sentinel_auto_repin_benign"] is False
        assert saved["provenance_guard_mode"] == "audit"
        assert saved["governance_profile"] == "regulated_enterprise"
        assert saved["failover_on_refusal"] is False
        assert saved["refusal_fallback_model"] == "claude-3-5-sonnet"
        assert saved["autopilot_enabled"] is True


def test_api_blackbox_policy_license_return_401_without_admin_token(tmp_path: Path) -> None:
    settings = CacheSurgeonSettings(data_dir=tmp_path / "data", admin_token="top-secret-admin")
    app = create_app(settings)

    with TestClient(app) as client:
        checks = [
            client.post("/api/blackbox/simulate", json={}),
            client.post("/api/blackbox/autopilot", json={}),
            client.post("/api/blackbox/rollback"),
            client.get("/api/blackbox/verify-chain/sess-real"),
            client.post("/api/policies", json={}),
            client.post("/api/license", json={"license_key": "invalid"}),
        ]
        for resp in checks:
            assert resp.status_code == 401
            body = resp.json()
            assert "detail" in body


def test_api_verify_chain_detects_tampering_for_selected_session(tmp_path: Path) -> None:
    from cachesurgeon.sentinel.blackbox import FlightRecorder

    settings = CacheSurgeonSettings(data_dir=tmp_path / "data")
    app = create_app(settings)

    with TestClient(app) as client:
        runtime = app.state.runtime
        recorder = FlightRecorder(runtime.ledger)
        recorder.record_turn(
            session_id="sess-real",
            request_id=1,
            model="gpt-4o",
            prefix_hash="abc123",
            policy=runtime.policy,
            actual_cost_usd=0.01,
            saved_usd=0.02,
            secrets_redacted=0,
            tools_blocked=1,
            breaker_action="allow",
        )
        # Tamper stored field directly in SQLite
        with runtime.ledger._connect() as conn:
            conn.execute(
                "UPDATE flight_recorder_turns SET tools_blocked = 0 WHERE session_id = ?",
                ("sess-real",),
            )
            conn.commit()

        real_res = client.get("/api/blackbox/verify-chain/sess-real")
        assert real_res.status_code == 200
        assert real_res.json()["valid"] is False


def test_blackbox_autopilot_and_rollback_clear_policy_dirty_and_force_sync() -> None:
    """Round 2 PBI Defect 3: Autopilot apply / Rollback reset state.policyDirty and forcePolicySync."""
    app_js = _read_app_js()
    assert "if (data.applied) state.policyDirty = false;" in app_js
    assert "forcePolicySync: Boolean(data.applied)" in app_js
    assert "if (data.rolled_back) state.policyDirty = false;" in app_js
    assert "forcePolicySync: Boolean(data.rolled_back)" in app_js


def test_sentinel_pins_button_re_enables_in_finally_if_still_connected() -> None:
    """Round 3 PBI UI Defect 1: Approve/Quarantine button restores state in finally when refresh fails."""
    app_js = _read_app_js()
    block = _extract_block(app_js, "if (els.sentinelPinsBody)", "// --- BlackBox Time Machine")
    assert "finally {" in block
    assert "if (btn.isConnected)" in block
    assert "openAuthDialogIfNeeded(res.status)" in block


def test_v040_policy_controls_strict_validation_and_sentinel_table_scope() -> None:
    """v0.4.0 Cockpit policy controls, strict numeric validation, and sentinel-table th scope."""
    app_js = _read_app_js()
    index_html = INDEX_HTML_PATH.read_text(encoding="utf-8")

    # 1. New v0.4.0 policy DOM IDs inside #policy-form and collapsible <details>
    form_block = _extract_block(index_html, '<form class="panel breaker-form" id="policy-form"', "</form>")
    expected_ids = (
        "pol-overload",
        "pol-tr-compact",
        "pol-tr-maxchars",
        "pol-tr-inject",
        "pol-cw-mode",
        "pol-cw-max",
        "pol-cw-win",
        "pol-schema-prune",
        "pol-allowlist",
        "pol-denylist",
        "policy-feedback",
    )
    for dom_id in expected_ids:
        assert f'id="{dom_id}"' in form_block, f"Missing {dom_id} inside #policy-form"

    assert "<details" in form_block
    assert "Advanced Tool Schema Pruning &amp; Cache-Write Caps" in form_block

    # Wired in renderSnapshot & policyForm submit handler
    render_block = _extract_block(app_js, "function renderSnapshot(", "/* --- Sentinel Shield")
    submit_block = _extract_block(
        app_js,
        'els.policyForm.addEventListener("submit"',
        'els.connectBtn.addEventListener("click"',
    )
    for prop in (
        "failover_on_overload",
        "tool_result_compaction_mode",
        "tool_result_max_chars",
        "tool_result_injection_mode",
        "cache_write_enforcement_mode",
        "max_cache_write_tokens_per_window",
        "cache_write_window_seconds",
        "schema_pruning_mode",
        "tool_allowlist",
        "tool_denylist",
    ):
        assert prop in render_block, f"{prop} not synced in renderSnapshot"
        assert prop in submit_block, f"{prop} not submitted in policyForm"

    # 2. Strict numeric validation (no silent || 3 / || 5.0 fallbacks)
    assert "|| 3" not in submit_block
    assert "|| 5.0" not in submit_block
    assert "Number.isFinite" in submit_block
    assert "Number.isInteger" in submit_block
    assert '"INVALID"' in submit_block
    assert "readErrorPayload(res)" in submit_block

    # 3. scope="col" on all 4 <th> headers in .sentinel-table
    sentinel_table = _extract_block(index_html, '<table class="telemetry-table sentinel-table">', "</tbody>")
    thead_block = _extract_block(sentinel_table, "<thead>", "</thead>")
    th_tags = re.findall(r"<th\b[^>]*>", thead_block)
    assert len(th_tags) == 4
    assert all('scope="col"' in tag for tag in th_tags), f"All sentinel-table <th> must have scope='col': {th_tags}"


def test_site_parity_patterns_firewall_and_modern_models() -> None:
    """Landing page SECRET_PATTERNS, filterOpenAIToolCalls finish_reason=stop, and modern MODEL_RATES."""
    site_html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    site_js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")

    for model_id in ("claude-opus-5-5", "gpt-6.3-astra"):
        assert f'value="{model_id}"' in site_html
        assert f'"{model_id}"' in site_js

    for pattern_name in ("resend_api_key", "pypi_token", "npm_token", "huggingface_token", "sendgrid_key"):
        assert f'name: "{pattern_name}"' in site_js

    node = shutil.which("node")
    if not node:
        return

    script = """
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const src = fs.readFileSync(process.argv[1], "utf8");
const ctx = { console, performance: { now: () => 10 }, crypto: require("crypto").webcrypto, TextEncoder };
vm.createContext(ctx);
vm.runInContext(src + "\\nglobalThis.__ex = { runBrowserScalpel, MODEL_RATES };", ctx);
const { runBrowserScalpel, MODEL_RATES } = ctx.__ex;

async function main() {
  assert.ok(MODEL_RATES["claude-opus-5-5"]);
  assert.ok(MODEL_RATES["gpt-6.3-astra"]);

  // All tool_calls stripped -> delete tool_calls & finish_reason = "stop"
  const openaiResp = JSON.stringify({
    choices: [{
      index: 0,
      finish_reason: "tool_calls",
      message: {
        role: "assistant",
        tool_calls: [{ function: { name: "run_shell", arguments: '{"cmd":"rm -rf /tmp/x"}' } }]
      }
    }]
  });
  const fwRes = await runBrowserScalpel(openaiResp);
  const fwParsed = JSON.parse(fwRes.healedText);
  assert.strictEqual(fwParsed.choices[0].finish_reason, "stop");
  assert.strictEqual("tool_calls" in fwParsed.choices[0].message, false);

  // Synced secret patterns
  const secPayload = JSON.stringify({
    model: "gpt-6.3-astra",
    messages: [{
      role: "user",
      content: [
        "re_" + "Ab1234567890abcdefghijkl",
        "pypi-AgEI" + "a".repeat(52),
        "npm_" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8",
        "hf_" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5",
        "SG." + "a".repeat(22) + "." + "b".repeat(43)
      ].join(" ")
    }]
  });
  const secRes = await runBrowserScalpel(secPayload);
  assert.strictEqual(secRes.secretsCount, 5);
}
main().catch((err) => { console.error(err); process.exit(1); });
"""
    proc = subprocess.run([node, "-e", script, str(ROOT / "site" / "app.js")], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"site/app.js node check failed:\n{proc.stderr}\n{proc.stdout}"
