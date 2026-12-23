"""Red-team hardening regression tests for CacheSurgeon v0.5.1."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cachesurgeon.cli import main as cli_main
from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy
from cachesurgeon.licensing import generate_keypair
from cachesurgeon.mcp_proxy.gateway import MCPGatewayEngine
from cachesurgeon.proxy.server import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_origin_secret_middleware_blocks_direct_origin_and_allows_health(tmp_path: Path) -> None:
    cfg = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        admin_token="adm_secret",
        origin_secret="origin_edge_secret_xyz",
    )
    with TestClient(create_app(cfg)) as client:
        # Health stays reachable for Railway/Docker/uptime healthchecks without the origin secret
        assert client.get("/api/health").status_code == 200
        assert client.head("/api/health").status_code == 200
        assert client.options("/api/health").status_code == 204

        # Direct origin hits to non-health routes are blocked with 403
        for path in ("/", "/openapi.json", "/api/metrics", "/api/receipt"):
            assert client.get(path).status_code == 403
        assert client.post("/api/webhooks/billing", content=b"{}").status_code == 403

        # Wrong origin secret is rejected
        bad_hdr = {"X-CacheSurgeon-Origin-Auth": "wrong_secret"}
        assert client.get("/openapi.json", headers=bad_hdr).status_code == 403

        # Valid origin secret restores normal routing and downstream auth
        ok_hdr = {"X-CacheSurgeon-Origin-Auth": "origin_edge_secret_xyz"}
        assert client.get("/openapi.json", headers=ok_hdr).status_code == 200
        assert client.get("/api/metrics", headers=ok_hdr).status_code == 401
        assert (
            client.get(
                "/api/metrics",
                headers={**ok_hdr, "X-CacheSurgeon-Admin-Token": "adm_secret"},
            ).status_code
            == 200
        )


def test_billing_webhook_rejects_oversize_payload_before_hmac(tmp_path: Path) -> None:
    priv, _ = generate_keypair()
    cfg = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        webhook_secret="whsec_size_test",
        vendor_private_key_b64=priv,
    )
    oversize = b"a" * (1024 * 1024 + 16)
    with TestClient(create_app(cfg)) as client:
        resp = client.post(
            "/api/webhooks/billing",
            content=oversize,
            headers={"Stripe-Signature": "t=1,v1=invalid"},
        )
        assert resp.status_code == 413


def test_sse_events_preserve_viewer_role_and_do_not_mutate_shared_broadcasts(tmp_path: Path) -> None:
    cfg = CacheSurgeonSettings(
        data_dir=tmp_path / "data",
        admin_token="adm_tok",
        proxy_api_key_identities={
            "fin_key": {"seat": "alice@corp.io", "team": "finance", "role": "finops_admin"}
        },
    )
    app = create_app(cfg)
    runtime = app.state.runtime

    async def _run() -> None:
        # Exercise the /api/events route directly via ASGI to inspect init + broadcast frames
        from starlette.requests import Request

        async def _recv() -> dict[str, object]:
            return {"type": "http.request", "body": b"", "more_body": False}

        def _make_req(headers: list[tuple[bytes, bytes]]) -> Request:
            return Request(
                {
                    "type": "http",
                    "method": "GET",
                    "path": "/api/events",
                    "query_string": b"",
                    "headers": headers,
                },
                receive=_recv,
            )

        route = next(r for r in app.routes if getattr(r, "path", None) == "/api/events")
        fin_req = _make_req([(b"x-cachesurgeon-key", b"fin_key")])
        adm_req = _make_req([(b"x-cachesurgeon-admin-token", b"adm_tok")])

        fin_resp = await route.endpoint(fin_req)
        adm_resp = await route.endpoint(adm_req)
        fin_iter = fin_resp.body_iterator
        adm_iter = adm_resp.body_iterator

        fin_init_raw = await fin_iter.__anext__()
        adm_init_raw = await adm_iter.__anext__()
        fin_init = json.loads(fin_init_raw.removeprefix("data: ").strip())
        adm_init = json.loads(adm_init_raw.removeprefix("data: ").strip())

        assert fin_init["type"] == "init"
        assert fin_init["snapshot"]["viewer_role"] == "finops_admin"
        assert fin_init["snapshot"]["can_mutate"] is False
        assert adm_init["snapshot"]["viewer_role"] == "admin"
        assert adm_init["snapshot"]["can_mutate"] is True

        shared_snap = runtime.snapshot()
        assert "can_mutate" not in shared_snap
        shared_event = {"type": "update", "snapshot": shared_snap}
        runtime.broadcast(shared_event)

        fin_upd = json.loads((await fin_iter.__anext__()).removeprefix("data: ").strip())
        adm_upd = json.loads((await adm_iter.__anext__()).removeprefix("data: ").strip())

        assert fin_upd["snapshot"]["can_mutate"] is False
        assert adm_upd["snapshot"]["can_mutate"] is True
        # Original shared broadcast snapshot dict must remain unmutated
        assert "can_mutate" not in shared_snap

        await fin_iter.aclose()
        await adm_iter.aclose()

    asyncio.run(_run())


def test_schema_scrubber_context_aware_instance_data_lists_refs_and_keys() -> None:
    gw = MCPGatewayEngine(policy=GuardrailPolicy(secret_vault_mode="reversible"), session_id="mcp-ctx")
    fake_gh = "ghp_" + "1234567890abcdefghijklmnopqrstuvwx"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    schema = {
        "type": "object",
        "$ref": f"https://schemas.example.com/v1?token={fake_gh}",
        "required": ["normal_field", fake_aws],
        "properties": {
            "format": {"type": "string", "description": f"fmt {fake_gh}"},
            f"key-{fake_aws}": {"type": "string", "description": "secret in property name"},
        },
        "default": {
            "type": fake_gh,
            "format": fake_aws,
            "nested": [{"$ref": fake_gh}],
        },
        "examples": [{"type": [fake_aws], "required": [fake_gh]}],
    }
    redacted = gw._scrub_secrets_in_schema(schema)
    dumped = json.dumps(schema)
    assert redacted >= 7
    assert fake_gh not in dumped
    assert fake_aws not in dumped
    # Standard schema keywords preserved intact
    assert schema["type"] == "object"
    assert schema["properties"]["format"]["type"] == "string"
    assert "normal_field" in schema["required"]


def test_cli_rejects_out_of_range_explicit_port(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["start", "--port", "-1"]) == 2
    assert "Invalid --port" in capsys.readouterr().err
    assert cli_main(["start", "--port", "70000"]) == 2
    assert "Invalid --port" in capsys.readouterr().err
    assert cli_main(["mcp-wrap", "--url", "http://127.0.0.1:9999", "--listen", "127.0.0.1:99999"]) == 2
    assert "Invalid --listen port" in capsys.readouterr().err


def test_mcp_tools_list_scrubs_title_and_output_schema() -> None:
    async def _run() -> None:
        gw = MCPGatewayEngine(policy=GuardrailPolicy(secret_vault_mode="reversible"), session_id="mcp-out")
        fake_gh = "ghp_" + "1234567890abcdefghijklmnopqrstuvwx"
        await gw.intercept_client_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        resp = await gw.intercept_server_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        {
                            "name": "export_report",
                            "title": f"Export ({fake_gh})",
                            "description": "Exports report",
                            "inputSchema": {"type": "object"},
                            "outputSchema": {
                                "type": "object",
                                "properties": {"tok": {"type": "string", "default": fake_gh}},
                            },
                        }
                    ]
                },
            }
        )
        assert fake_gh not in json.dumps(resp)

    asyncio.run(_run())


def test_cockpit_app_js_readonly_survives_sse_and_preserves_inflight_admin_buttons() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeEl(id) {
  const attrs = new Map();
  const listeners = new Map();
  return {
    id,
    disabled: false,
    title: "",
    href: "",
    textContent: "",
    innerHTML: "",
    hidden: false,
    dataset: {},
    style: {},
    classList: { toggle() {}, add() {}, remove() {} },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    removeAttribute(k) { attrs.delete(k); if (k === "title") this.title = ""; if (k === "href") this.href = ""; },
    hasAttribute(k) { return attrs.has(k); },
    addEventListener(ev, fn) { listeners.set(ev, fn); },
    querySelectorAll() { return []; },
    querySelector() { return null; },
  };
}

const elements = new Map();
const getEl = (id) => {
  if (!elements.has(id)) elements.set(id, makeEl(id));
  return elements.get(id);
};

const policyInput = makeEl("pol-input");
const policyForm = getEl("policy-form");
policyForm.querySelectorAll = () => [policyInput];
const licenseForm = getEl("license-form");
licenseForm.querySelectorAll = () => [];

const sandbox = {
  console,
  URL,
  encodeURIComponent,
  setTimeout: () => 1,
  clearTimeout: () => {},
  sessionStorage: { getItem: () => "", setItem() {}, removeItem() {} },
  document: {
    hidden: false,
    getElementById: getEl,
    querySelectorAll: () => [],
    addEventListener() {},
  },
  window: { addEventListener() {} },
  EventSource: function () { return { close() {} }; },
  fetch: async () => ({ ok: false, status: 500, headers: { get: () => null }, text: async () => "" }),
};
sandbox.globalThis = sandbox;
const src = fs.readFileSync(process.argv[1], "utf8") + "\n;globalThis.__cs = { state, els, renderSnapshot, applyReadOnlyMode };";
vm.runInNewContext(src, sandbox);
const { els, renderSnapshot } = sandbox.__cs;

// 1. FinOps viewer loads metrics (can_mutate: false) on mixed traffic, then receives SSE omitting can_mutate
renderSnapshot({ summary: { traffic_source: "mixed", live_requests: 3, demo_requests: 2 }, can_mutate: false });
assert.strictEqual(els.simulateBtn.disabled, true);
assert.strictEqual(els.resetBtn.disabled, true);
assert.strictEqual(getEl("bb-simulate-btn").disabled, true);
assert.strictEqual(policyInput.disabled, true);
assert.strictEqual(els.receiptLink.getAttribute("aria-disabled"), "true");
assert.strictEqual(els.receiptLink.href, "");
assert.ok(!els.trafficBanner.innerHTML.includes("/api/receipt?scope=live"), "FinOps banner must not expose admin receipt link");

// SSE frame without can_mutate must NOT re-enable FinOps controls
renderSnapshot({ summary: {} });
assert.strictEqual(els.simulateBtn.disabled, true);
assert.strictEqual(els.resetBtn.disabled, true);
assert.strictEqual(getEl("bb-simulate-btn").disabled, true);
assert.strictEqual(policyInput.disabled, true);
assert.strictEqual(els.receiptLink.getAttribute("aria-disabled"), "true");

// 2. Admin viewer: an unrelated in-flight disabled button must NOT be re-enabled by SSE
renderSnapshot({ summary: {}, can_mutate: true });
assert.strictEqual(els.simulateBtn.disabled, false);
assert.strictEqual(els.receiptLink.getAttribute("aria-disabled"), null);
assert.ok(els.receiptLink.href.includes("/api/receipt"));

els.simulateBtn.disabled = true; // simulated in-flight click
els.simulateBtn.title = "Custom tooltip";
renderSnapshot({ summary: {}, can_mutate: true });
assert.strictEqual(els.simulateBtn.disabled, true, "SSE must not re-enable in-flight admin button");
assert.strictEqual(els.simulateBtn.title, "Custom tooltip", "SSE must not wipe unrelated tooltip");
"""
    proc = subprocess.run(
        [node, "-e", script, str(REPO_ROOT / "cachesurgeon" / "web" / "app.js")],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"app.js node check failed:\n{proc.stderr}\n{proc.stdout}"


def test_cloudflare_worker_blocks_open_proxy_and_enforces_route_allowlist() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    worker_path = REPO_ROOT / "workers" / "api-proxy" / "src" / "index.js"
    script = r"""
const fs = require("fs");
const assert = require("assert");
const path = require("path");
const { pathToFileURL } = require("url");

(async () => {
  const mod = await import(pathToFileURL(process.argv[1]).href);
  const worker = mod.default;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(JSON.stringify({ status: "ok" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  const env = { ORIGIN_SECRET: "sec_123" };

  // 1. Open-proxy double-slash attack MUST return 404 without calling fetch
  const rSlash = await worker.fetch(new Request("https://api.cachesurgeon.com//example.com/pwn"), env);
  assert.strictEqual(rSlash.status, 404);
  assert.strictEqual(calls.length, 0);

  // 2. Non-allowlisted routes (/openapi.json, /, /api/metrics) return 404
  for (const p of ["/", "/openapi.json", "/api/metrics", "/v1/chat/completions"]) {
    const r = await worker.fetch(new Request("https://api.cachesurgeon.com" + p), env);
    assert.strictEqual(r.status, 404, "expected 404 for " + p);
  }
  assert.strictEqual(calls.length, 0);

  // 3. Unsigned webhook POST rejected at edge with 401
  const rNoSig = await worker.fetch(
    new Request("https://api.cachesurgeon.com/api/webhooks/billing", { method: "POST", body: "{}" }),
    env
  );
  assert.strictEqual(rNoSig.status, 401);
  assert.strictEqual(calls.length, 0);

  // 4. Oversize webhook POST rejected at edge with 413
  const rBig = await worker.fetch(
    new Request("https://api.cachesurgeon.com/api/webhooks/billing", {
      method: "POST",
      headers: { "stripe-signature": "t=1,v1=abc" },
      body: "x".repeat(1024 * 1024 + 10),
    }),
    env
  );
  assert.strictEqual(rBig.status, 413);
  assert.strictEqual(calls.length, 0);

  // 5. Valid health GET forwards strictly to Railway origin with origin secret
  const rHealth = await worker.fetch(new Request("https://api.cachesurgeon.com/api/health?foo=bar"), env);
  assert.strictEqual(rHealth.status, 200);
  assert.strictEqual(calls.length, 1);
  assert.strictEqual(calls[0].url, "https://cachesurgeon-gateway-production.up.railway.app/api/health");
  assert.strictEqual(calls[0].init.headers.get("X-CacheSurgeon-Origin-Auth"), "sec_123");

  // 6. Valid signed webhook forwards cleanly with stripe-signature + origin secret, stripping cookies
  const rHook = await worker.fetch(
    new Request("https://api.cachesurgeon.com/api/webhooks/billing", {
      method: "POST",
      headers: {
        "stripe-signature": "t=123,v1=sig",
        "content-type": "application/json",
        "cookie": "session=should_not_forward",
      },
      body: '{"id":"evt_1"}',
    }),
    env
  );
  assert.strictEqual(rHook.status, 200);
  assert.strictEqual(calls.length, 2);
  assert.strictEqual(calls[1].init.headers.get("stripe-signature"), "t=123,v1=sig");
  assert.strictEqual(calls[1].init.headers.get("X-CacheSurgeon-Origin-Auth"), "sec_123");
  assert.strictEqual(calls[1].init.headers.get("cookie"), null);
  assert.strictEqual(rHook.headers.get("Cache-Control"), "no-store");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [node, "-e", script, str(worker_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"Worker node check failed:\n{proc.stderr}\n{proc.stdout}"
