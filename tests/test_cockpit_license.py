"""Exercise the actual Cockpit script with a deterministic clock and local browser stubs."""

import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "cachesurgeon" / "web"


def test_licensing_dialog_explains_restart_and_renewal():
    page = (WEB / "index.html").read_text(encoding="utf-8")
    dialog = page.split('id="license-dialog"', 1)[1].split("</dialog>", 1)[0]
    assert "gateway restarts" in dialog and "CACHESURGEON_LICENSE_KEY" in dialog
    assert "renewal" in dialog


def test_idle_paid_badge_refreshes_once_and_respects_renewals():
    node = shutil.which("node")
    if not node:
        pytest.skip("Cockpit logic requires Node.js")
    script = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");
const source = require("node:fs").readFileSync(process.argv[1], "utf8");
const day = 86400000;
let now = Date.UTC(2030, 0, 1), skew = 3 * day, stream, current;
const paid = days => ({tier: "team", valid: true, expires_at: new Date(now + days * day).toISOString()});
const expired = {tier: "community", valid: false, error: "License key has expired."};
const timers = new Map(), elements = {}, calls = [];
const element = () => ({value: "", dataset: {}, addEventListener(name, fn) { this[name] = fn; }});
const document = {
  ...element(), hidden: false, querySelectorAll: () => [],
  getElementById: id => elements[id] ??= element(),
};
const response = (license, time = now) => ({
  ok: true, headers: {get: name => name === "Date" ? new Date(time).toUTCString() : null},
  json: async () => ({license, snapshot: {license}})
});
let answer = () => response(current);
const context = {
  document, sessionStorage: {getItem: () => "test-admin"},
  Date: class extends Date { static now() { return now + skew; } },
  EventSource: class { constructor() { stream = this; } },
  setTimeout(fn, delay) {
    assert.ok(delay > 0 && delay <= 2147483647);
    const id = Symbol();
    timers.set(id, {fn, delay});
    return id;
  },
  clearTimeout: id => timers.delete(id),
  async fetch(url, options) {
    if (url === "/api/license") return response(current);
    if (url !== "/api/metrics") return {ok: false};
    calls.push(options);
    return answer();
  }
};
const dispatch = license => stream.onmessage({data: JSON.stringify({snapshot: {license}})});
const flush = () => new Promise(resolve => setImmediate(resolve));
async function tick() {
  assert.equal(timers.size, 1);
  const [[id, {fn, delay}]] = timers;
  timers.delete(id);
  now += delay;
  fn();
  await flush();
}
(async () => {
  current = paid(35);
  await vm.runInNewContext(source, context);
  const badge = elements["tier-pill"];
  assert.equal(badge.textContent, "TEAM EDITION");
  dispatch(current);
  await tick(); // More than one signed 32-bit timer is necessary.
  assert.equal(calls.length, 1);
  document.hidden = true;
  current = expired;
  await tick();
  assert.equal(calls.length, 1);
  document.hidden = false;
  document.visibilitychange();
  document.visibilitychange();
  await flush();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].headers["X-CacheSurgeon-Admin-Token"], "test-admin");
  assert.equal(calls[1].cache, "no-store");
  assert.equal(badge.textContent, "COMMUNITY EDITION");
  assert.equal(timers.size, 0);

  // Activate while open. An older in-flight expiry response must not replace a renewal.
  current = paid(7);
  await elements["license-form"].submit({preventDefault() {}});
  assert.equal(badge.textContent, "TEAM EDITION");
  let release;
  answer = () => new Promise(resolve => { release = resolve; });
  await tick();
  dispatch(paid(35));
  release(response(expired));
  await flush();
  assert.equal(badge.textContent, "TEAM EDITION");
  assert.equal(timers.size, 1);
  dispatch(expired);
  assert.equal(timers.size, 0);

  // A clock jump plus a stuck server date must not trigger a request loop.
  const fixed = now;
  current = paid(7);
  answer = () => response(current, fixed);
  dispatch(current);
  skew += 10 * day;
  document.visibilitychange();
  await flush();
  await tick();
  document.visibilitychange();
  dispatch(current);
  await flush();
  assert.equal(timers.size, 0);
  assert.equal(calls.length, 5);
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
    result = subprocess.run([node, "-e", script, str(WEB / "app.js")], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


def test_cockpit_labels_modeled_and_non_demo_savings():
    page = (WEB / "index.html").read_text(encoding="utf-8")
    source = (WEB / "app.js").read_text(encoding="utf-8")
    for content in (page, source):
        assert "MODELED SAVINGS (USD)" in content
        assert "VERIFIED SPEND SAVED" not in content
        assert "bill cut" not in content and "live proxied" not in content
    assert "MODELED SAVINGS (INCLUDES DEMO)" in source
    assert "non-demo gateway turns" in source and "Export Non-Demo Receipt" in source
    assert "/api/receipt?scope=live" in source
