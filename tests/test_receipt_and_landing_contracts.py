"""Contract, provenance, and behavioral regression tests for receipts, Cockpit, and landing page."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from cachesurgeon import __version__
from cachesurgeon.cli import main as cli_main
from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy, MODEL_PRICING
from cachesurgeon.proxy.server import create_app
from cachesurgeon.receipts import render_executive_receipt_html
from cachesurgeon.sentinel.governance import build_governance_attestation
from cachesurgeon.sentinel.verifier import SentinelVerifier
from cachesurgeon.storage.ledger import TelemetryLedger

ROOT = Path(__file__).resolve().parent.parent


def _record_turn(ledger: TelemetryLedger, *, is_demo: bool, saved_usd: float = 0.01) -> None:
    ledger.record_request(
        {
            "session_id": "demo-sess" if is_demo else "live-sess",
            "provider": "openai",
            "original_model": "gpt-4.1",
            "target_model": "gpt-4.1",
            "prompt_tokens": 1000,
            "cached_tokens": 800,
            "completion_tokens": 100,
            "raw_cost_usd": 0.02,
            "actual_cost_usd": 0.02 - saved_usd,
            "saved_usd": saved_usd,
            "is_demo": is_demo,
        }
    )


def test_ledger_summary_tracks_traffic_source_and_include_demo(tmp_path: Path) -> None:
    ledger = TelemetryLedger(tmp_path / "ledger.db")

    empty = ledger.summary()
    assert empty["traffic_source"] == "empty"
    assert empty["live_requests"] == 0
    assert empty["demo_requests"] == 0
    assert empty["has_demo_data"] is False

    _record_turn(ledger, is_demo=True, saved_usd=0.05)
    ledger.record_incident("demo-sess", "secret_redacted", "high", "Demo secret", is_demo=True)

    sim = ledger.summary()
    assert sim["traffic_source"] == "simulated"
    assert sim["live_requests"] == 0
    assert sim["demo_requests"] == 1
    assert sim["demo_incidents"] == 1
    assert sim["has_demo_data"] is True

    sim_live_only = ledger.summary(include_demo=False)
    assert sim_live_only["traffic_source"] == "empty"
    assert sim_live_only["total_requests"] == 0
    assert sim_live_only["total_saved_usd"] == 0.0

    _record_turn(ledger, is_demo=False, saved_usd=0.12)
    ledger.record_incident("live-sess", "tool_blocked", "critical", "Live block", is_demo=False)

    mixed = ledger.summary()
    assert mixed["traffic_source"] == "mixed"
    assert mixed["live_requests"] == 1
    assert mixed["demo_requests"] == 1
    assert mixed["live_incidents"] == 1
    assert mixed["demo_incidents"] == 1
    assert mixed["has_demo_data"] is True

    live_only = ledger.summary(include_demo=False)
    assert live_only["traffic_source"] == "live"
    assert live_only["total_requests"] == 1
    assert live_only["live_requests"] == 1
    assert live_only["demo_requests"] == 0
    assert live_only["total_saved_usd"] == 0.12


def test_ledger_summary_cache_invalidates_across_processes(tmp_path: Path) -> None:
    """H3: External SQLite writers (e.g. `cachesurgeon demo`) must bust in-process _summary_cache."""
    db_path = tmp_path / "shared.db"
    reader = TelemetryLedger(db_path)
    writer = TelemetryLedger(db_path)

    assert reader.summary()["traffic_source"] == "empty"
    _record_turn(writer, is_demo=True, saved_usd=0.07)
    writer.record_incident("demo-sess", "secret_redacted", "high", "External demo write", is_demo=True)

    after_demo = reader.summary()
    assert after_demo["total_requests"] == 1
    assert after_demo["traffic_source"] == "simulated"
    assert after_demo["total_saved_usd"] == 0.07

    _record_turn(writer, is_demo=False, saved_usd=0.13)
    after_live = reader.summary()
    assert after_live["total_requests"] == 2
    assert after_live["traffic_source"] == "mixed"
    assert after_live["live_requests"] == 1


def test_api_health_emits_cors_and_pna_headers_without_widening_admin_routes(tmp_path: Path) -> None:
    """H1: /api/health supports GET + OPTIONS preflight with CORS + Private-Network headers by default."""
    app = create_app(CacheSurgeonSettings(data_dir=tmp_path / "data", admin_token="secret"))
    with TestClient(app) as client:
        for method in ("GET", "OPTIONS"):
            resp = client.request(
                method,
                "/api/health",
                headers={
                    "Origin": "https://cachesurgeon.com",
                    "Access-Control-Request-Private-Network": "true",
                },
            )
            assert resp.status_code == (200 if method == "GET" else 204)
            assert resp.headers.get("access-control-allow-origin") == "*"
            assert resp.headers.get("access-control-allow-private-network") == "true"
            assert "access-control-allow-credentials" not in resp.headers

        metrics_resp = client.get("/api/metrics", headers={"Origin": "https://cachesurgeon.com"})
        assert metrics_resp.status_code == 401
        assert "access-control-allow-origin" not in metrics_resp.headers


def test_api_receipt_labels_simulated_mixed_and_live_scope(tmp_path: Path) -> None:
    app = create_app(CacheSurgeonSettings(data_dir=tmp_path / "data"))
    with TestClient(app) as client:
        sim_resp = client.post("/api/demo/simulate")
        assert sim_resp.status_code == 200
        assert sim_resp.json()["summary"]["traffic_source"] == "simulated"

        sim_receipt = client.get("/api/receipt")
        assert sim_receipt.status_code == 200
        assert "SIMULATED / DEMO DATA" in sim_receipt.text
        assert "Simulated Savings (Demo)" in sim_receipt.text
        assert "Print / Save Demo PDF (Not for Expense Approval)" in sim_receipt.text
        assert ">SIMULATED<" in sim_receipt.text

        live_empty_receipt = client.get("/api/receipt?scope=live")
        assert live_empty_receipt.status_code == 200
        assert "NO PROXIED TRAFFIC RECORDED YET" in live_empty_receipt.text
        assert "No non-demo gateway traffic recorded yet." in live_empty_receipt.text

        _record_turn(app.state.runtime.ledger, is_demo=False, saved_usd=0.25)
        app.state.runtime.ledger.record_incident(
            "live-sess", "tool_blocked", "high", "Live tool firewall block", is_demo=False
        )

        mixed_receipt = client.get("/api/receipt")
        assert mixed_receipt.status_code == 200
        assert "MIXED TRAFFIC — INCLUDES SIMULATED DATA" in mixed_receipt.text
        assert "Modeled Savings (Includes Demo)" in mixed_receipt.text
        assert "Reconcile modeled USD amounts with provider invoices" in mixed_receipt.text

        live_receipt = client.get("/api/receipt?scope=live")
        assert live_receipt.status_code == 200
        assert "RECORDED NON-DEMO GATEWAY TRAFFIC" in live_receipt.text
        assert "Modeled Savings (USD)" in live_receipt.text
        assert "local tests and mock providers" in live_receipt.text
        assert "Reconcile modeled USD amounts with provider invoices" in live_receipt.text
        assert ">Non-demo<" in live_receipt.text
        assert "Live tool firewall block" in live_receipt.text
        assert "SIMULATED / DEMO DATA" not in live_receipt.text
        for receipt in (sim_receipt, live_empty_receipt, mixed_receipt, live_receipt):
            assert "VERIFIED LIVE PROXY" not in receipt.text
            assert "Verified Spend Saved" not in receipt.text
            assert "current run-rate" not in receipt.text


def test_prometheus_and_governance_attestation_exclude_demo_rows(tmp_path: Path) -> None:
    """M4: Prometheus /metrics and Ed25519 Governance Attestations must exclude is_demo=1 records."""
    ledger = TelemetryLedger(tmp_path / "gov_demo.db")
    verifier = SentinelVerifier(data_dir=tmp_path, ledger=ledger)
    policy = GuardrailPolicy()

    _record_turn(ledger, is_demo=True, saved_usd=4.50)
    ledger.record_incident("demo-sess", "loop_pivoted", "high", "Demo loop", is_demo=True)
    ledger.record_sentinel_finding(
        {
            "session_id": "demo-sess",
            "kind": "provenance_exfil_blocked",
            "severity": "critical",
            "tool_name": "demo_tool",
            "summary": "Demo exfil",
            "is_demo": True,
        }
    )

    prom = ledger.prometheus_metrics()
    assert "cachesurgeon_requests_total 0" in prom
    assert "cachesurgeon_saved_usd_total 0.0" in prom

    bundle = build_governance_attestation(policy, ledger, verifier, org_name="Acme")
    totals = bundle["attestation"]["enforcement_totals"]
    assert totals["total_requests"] == 0
    assert totals["loops_prevented"] == 0
    assert totals["provenance_exfil_blocked"] == 0


def test_receipt_fallback_handles_demo_requests_without_traffic_source() -> None:
    """M4: Direct caller omitting traffic_source with demo_requests > 0 and incidents=[] still stamps SIMULATED."""
    html = render_executive_receipt_html(
        org_name="Acme",
        tier="pro",
        summary={"total_requests": 2, "demo_requests": 2, "live_requests": 0, "total_saved_usd": 0.42},
        incidents=[],
    )
    assert "SIMULATED / DEMO DATA" in html
    assert "Simulated Savings (Demo)" in html
    assert "print-color-adjust: exact" in html


def test_cli_receipt_live_only_and_nested_output_dir(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    ledger = TelemetryLedger(data_dir / "cachesurgeon.db")
    _record_turn(ledger, is_demo=True, saved_usd=0.99)
    _record_turn(ledger, is_demo=False, saved_usd=0.11)

    out_all = tmp_path / "nested" / "all.html"
    out_live = tmp_path / "nested" / "live.html"
    assert cli_main(["--data-dir", str(data_dir), "receipt", "--out", str(out_all)]) == 0
    assert cli_main(["--data-dir", str(data_dir), "receipt", "--live-only", "--out", str(out_live)]) == 0

    all_html = out_all.read_text(encoding="utf-8")
    live_html = out_live.read_text(encoding="utf-8")
    assert "MIXED TRAFFIC — INCLUDES SIMULATED DATA" in all_html
    assert "RECORDED NON-DEMO GATEWAY TRAFFIC" in live_html
    assert "$0.1100" in live_html


def test_landing_page_parity_and_node_scalpel_behavior() -> None:
    """H2, M1, M2, L1, L2: Landing page version/pricing parity and behavioral JS execution in Node."""
    site_html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    site_js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")

    # Version & pricing parity (M1)
    assert f'"softwareVersion": "{__version__}"' in site_html
    assert f"OPEN-CORE ACTIVE AGENT GATEWAY • v{__version__}" in site_html
    assert "v0.1.1" not in site_html
    assert "v0.1.1" not in site_js
    gpt5 = MODEL_PRICING["gpt-5"]
    assert f"(${gpt5.input_per_m:.2f} / ${gpt5.cached_input_per_m:.3f} cached per 1M)" in site_html
    # Pre-JS static calculator values match default formula (12 seats, 80 turns, 45K ctx, Sonnet 4)
    assert "$22,171" in site_html
    assert "Monthly difference before fees" in site_html
    assert 'id="out-team-fee" aria-live="polite">$299/mo' in site_html

    assert 'class="skip-link"' in site_html
    assert 'role="tablist"' in site_html
    assert 'data-specimen="custom"' in site_html
    assert 'id="custom-payload"' in site_html
    assert 'id="run-scalpel-btn"' in site_html
    assert 'id="download-estimate-btn"' in site_html
    assert 'id="probe-local-btn"' in site_html
    assert "http://127.0.0.1:8787/api/receipt?scope=live" in site_html
    assert "PROJECTED ESTIMATE — NOT VERIFIED TELEMETRY" in site_html

    node = shutil.which("node")
    if not node:
        return

    for js_path in (ROOT / "site" / "app.js", ROOT / "cachesurgeon" / "web" / "app.js"):
        proc = subprocess.run([node, "--check", str(js_path)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"node --check failed for {js_path}:\n{proc.stderr}"

    # Behavioral verification of site/app.js scalpel functions in Node vm
    node_script = """
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const src = fs.readFileSync(process.argv[1], "utf8");
const ctx = {
  console,
  performance: { now: () => 10 },
  crypto: require("crypto").webcrypto,
  TextEncoder,
  setTimeout,
  clearTimeout,
};
vm.createContext(ctx);
vm.runInContext(src + "\\nglobalThis.__testExports = { SPECIMENS, runBrowserScalpel };", ctx);
const { SPECIMENS, runBrowserScalpel } = ctx.__testExports;

async function main() {
  // 1. SPECIMENS.prefix.rawCode MUST be valid JSON
  const parsedPrefix = JSON.parse(SPECIMENS.prefix.rawCode);
  assert.strictEqual(parsedPrefix.model, "claude-sonnet-4");

  // 2. Running scalpel on Specimen 01 produces valid JSON, sorted tools, hour-bucketed TS, and cache_control
  const resPrefix = await runBrowserScalpel(SPECIMENS.prefix.rawCode);
  const healedPrefix = JSON.parse(resPrefix.healedText);
  assert.strictEqual(healedPrefix.tools[0].name, "edit_file");
  assert.strictEqual(healedPrefix.tools[1].name, "run_tests");
  assert.ok(healedPrefix.tools[1].cache_control && healedPrefix.tools[1].cache_control.type === "ephemeral");
  assert.ok(healedPrefix.system.includes("2026-11-28T05:00:00"));
  assert.ok(resPrefix.verdict.includes("PREFIX HEALED"));

  // 3. Running scalpel on Specimen 03 MUST block run_shell rm -rf and NOT report PREFIX VERIFIED
  const resFirewall = await runBrowserScalpel(SPECIMENS.firewall.rawCode);
  assert.ok(resFirewall.toolsBlocked >= 1, "expected destructive tool call blocked");
  assert.ok(resFirewall.verdict.includes("ROGUE TOOL"), resFirewall.verdict);
  const healedFw = JSON.parse(resFirewall.healedText);
  assert.strictEqual(healedFw.message.tool_calls.length, 1);
  assert.strictEqual(healedFw.message.tool_calls[0].name, "read_file");

  // 4. Secret detectors match Anthropic, Stripe, GitHub, JWT, PEM while sparing credential-less DB URLs & clean tools
  const secretPayload = JSON.stringify({
    model: "gpt-4.1",
    tools: [{ name: "a_clean", params: { x: 1 } }],
    messages: [{
      role: "user",
      content: [
        "anth=" + "sk-ant-" + "1234567890abcdefghij",
        "stripe=" + "sk_live_" + "1234567890abcdefghij",
        "gh=" + "ghp_" + "1234567890abcdefghij",
        "jwt=" + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk",
        "safe_db=postgres://localhost:5432/app"
      ].join(" ")
    }]
  });
  const resSecrets = await runBrowserScalpel(secretPayload);
  assert.strictEqual(resSecrets.secretsCount, 4);
  assert.ok(resSecrets.healedText.includes("postgres://localhost:5432/app"));
  assert.ok(!resSecrets.rules.includes("sorted_tools_canonical"));
  assert.ok(!resSecrets.rules.includes("canonical_json_keys"));
}
main().catch((err) => { console.error(err); process.exit(1); });
"""
    proc = subprocess.run([node, "-e", node_script, str(ROOT / "site" / "app.js")], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"site/app.js behavioral check failed:\n{proc.stderr}\n{proc.stdout}"


def test_landing_estimate_seat_limit_export_and_quickstart() -> None:
    """The cache scenarios do not measure paid uplift. Copied setup never runs a benchmark."""
    html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    assert "eight billable Anthropic requests" in html
    assert "ANTHROPIC_API_KEY" in html
    for block in ("install-cmd", "gateway-code-block", "quickstart-code-block"):
        snippet = html.split(f'id="{block}">', 1)[1].split("</code>", 1)[0]
        assert "cachesurgeon bench" not in snippet
    assert "monthly ROI" not in html
    assert "Monthly net savings" not in html

    node = shutil.which("node")
    if not node:
        return
    script = """
const assert = require("assert");
const vm = require("vm");
const src = require("fs").readFileSync(process.argv[1], "utf8");
let report;
const ctx = {
  Blob: class { constructor(parts) { report = parts.join(""); } },
  URL: { createObjectURL() { return "blob:fixture"; } },
  setTimeout() {},
};
vm.createContext(ctx);
vm.runInContext(src, ctx);
const inputs = { "rng-seats": 12, "rng-turns": 80, "rng-ctx": 45, "sel-model": "claude-sonnet-4" };
const elements = {};
ctx.document = {
  getElementById(id) { return elements[id] ??= { value: inputs[id] }; },
  createElement() { return { click() {}, remove() {} }; },
  body: { appendChild() {} },
};
function checkEstimate(seats, model, provider, expectedFee) {
  ctx.document.getElementById("rng-seats").value = seats;
  ctx.document.getElementById("sel-model").value = model;
  ctx.updateCalculator();
  ctx.downloadProjectedEstimate();
  const snippet = elements["quickstart-code-block"].textContent;
  assert(snippet.startsWith("export " + provider + "_BASE_URL="));
  assert(!snippet.includes("cachesurgeon bench"));
  assert.strictEqual(elements["out-team-fee"].textContent, expectedFee);
  assert(report.includes(expectedFee));
  assert(report.includes(elements["out-save-mo"].textContent));
  assert(!/payback|monthly ROI|net savings|cachesurgeon bench/i.test(report));
  if (seats > 25) assert(!report.includes("$299/mo"));
}
checkEstimate(12, "claude-sonnet-4", "ANTHROPIC", "$299/mo");
assert.strictEqual(elements["out-save-mo"].textContent, "$1,848/mo");
assert.strictEqual(elements["out-annual-save"].textContent, "$22,171");
checkEstimate(26, "gpt-4.1", "OPENAI", "Over 25 seats");
checkEstimate(25, "gpt-4.1", "OPENAI", "$299/mo");
"""
    subprocess.run([node, "-e", script, str(ROOT / "site" / "app.js")], check=True)
