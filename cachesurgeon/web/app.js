const state = {
  snapshot: null,
  selectedRequestId: null,
  lastTriggerEl: null,
  adminToken: sessionStorage.getItem("cachesurgeon_admin_token") || "",
  eventSource: null,
};

const els = {
  tierPill: document.getElementById("tier-pill"),
  receiptLink: document.getElementById("receipt-link"),
  authDialog: document.getElementById("auth-dialog"),
  authForm: document.getElementById("auth-form"),
  authTokenInput: document.getElementById("auth-token-input"),
  authFeedback: document.getElementById("auth-feedback"),
  kpiSaved: document.getElementById("kpi-saved"),
  kpiSavingsPct: document.getElementById("kpi-savings-pct"),
  kpiCache: document.getElementById("kpi-cache"),
  kpiHealed: document.getElementById("kpi-healed"),
  kpiSecrets: document.getElementById("kpi-secrets"),
  kpiThreatsSub: document.getElementById("kpi-threats-sub"),
  kpiLoops: document.getElementById("kpi-loops"),
  kpiRequests: document.getElementById("kpi-requests"),
  requestsBody: document.getElementById("requests-body"),
  xrayMeta: document.getElementById("xray-meta"),
  xrayStatus: document.getElementById("xray-status"),
  xrayRawHash: document.getElementById("xray-raw-hash"),
  xrayHealedHash: document.getElementById("xray-healed-hash"),
  xrayRaw: document.getElementById("xray-raw"),
  xrayHealed: document.getElementById("xray-healed"),
  incidentCount: document.getElementById("incident-count"),
  incidentList: document.getElementById("incident-list"),
  simulateBtn: document.getElementById("simulate-btn"),
  resetBtn: document.getElementById("reset-btn"),
  connectBtn: document.getElementById("connect-btn"),
  licenseBtn: document.getElementById("license-btn"),
  connectDialog: document.getElementById("connect-dialog"),
  licenseDialog: document.getElementById("license-dialog"),
  licenseSummary: document.getElementById("license-summary"),
  licenseForm: document.getElementById("license-form"),
  licenseKeyInput: document.getElementById("license-key-input"),
  licensePubInput: document.getElementById("license-pub-input"),
  licenseFeedback: document.getElementById("license-feedback"),
  policyForm: document.getElementById("policy-form"),
  policySavedTag: document.getElementById("policy-saved-tag"),
  polSurgeon: document.getElementById("pol-surgeon"),
  polAnthropic: document.getElementById("pol-anthropic"),
  polTtl: document.getElementById("pol-ttl"),
  polVault: document.getElementById("pol-vault"),
  polFirewall: document.getElementById("pol-firewall"),
  polBreaker: document.getElementById("pol-breaker"),
  polRepeats: document.getElementById("pol-repeats"),
  polBudget: document.getElementById("pol-budget"),
  polCascade: document.getElementById("pol-cascade"),
};

function esc(val) {
  return String(val ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderXray(req) {
  if (!req) {
    els.xrayMeta.textContent = "Select a request above to inspect prefix hash healing.";
    els.xrayStatus.textContent = "STANDBY";
    els.xrayRawHash.textContent = "—";
    els.xrayHealedHash.textContent = "—";
    els.xrayRaw.textContent = "Waiting for traffic...";
    els.xrayHealed.textContent = "Waiting for traffic...";
    return;
  }
  const fixes = (req.fixes_applied || []).join(", ") || "already canonical";
  const extras = [];
  if (req.secrets_redacted > 0) extras.push(`${req.secrets_redacted} secrets vaulted`);
  if (req.tools_blocked > 0) extras.push(`${req.tools_blocked} rogue tools blocked`);
  if (req.proxy_overhead_ms > 0) extras.push(`${req.proxy_overhead_ms}ms overhead`);
  els.xrayMeta.textContent = `${req.target_model} • session ${req.session_id} • fixes: ${fixes}${
    extras.length ? ` • ${extras.join(" • ")}` : ""
  }`;
  els.xrayStatus.textContent = req.cache_miss_prevented
    ? "MISS PREVENTED"
    : (req.fixes_applied || []).length
      ? "PREFIX HEALED"
      : "VERIFIED";
  els.xrayRawHash.textContent = req.raw_prefix_hash || "—";
  els.xrayHealedHash.textContent = req.healed_prefix_hash || "—";
  const fmtPreview = (txt) => (txt ? (txt.length >= 315 ? `${txt}…` : txt) : "(empty prefix)");
  els.xrayRaw.textContent = fmtPreview(req.raw_preview);
  els.xrayHealed.textContent = fmtPreview(req.healed_preview);
}

function renderSnapshot(snap) {
  if (!snap) return;
  state.snapshot = snap;
  const s = snap.summary || {};
  const lic = snap.license || {};

  els.tierPill.textContent = `${(lic.tier || "community").toUpperCase()} EDITION`;
  els.licenseSummary.textContent = `Active Tier: ${(lic.tier || "community").toUpperCase()} • Org: ${
    lic.org || snap.org_name
  } • Seats: ${lic.seats || 1}${lic.expires_at ? ` • Expires: ${lic.expires_at}` : ""}`;

  const ttl = snap.ttl_warmer || {};
  const totalThreats = (s.secrets_redacted || 0) + (s.tools_blocked || 0);
  els.kpiSaved.textContent = `$${Number(s.total_saved_usd || 0).toFixed(4)}`;
  els.kpiSavingsPct.textContent = `${s.savings_pct || 0}% bill cut • ${Number(
    s.avg_overhead_ms || 0
  ).toFixed(1)}ms proxy overhead`;
  els.kpiCache.textContent = `${s.cache_hit_pct || 0}%`;
  els.kpiHealed.textContent = `${s.prefixes_healed || 0} prefixes healed • ${Number(
    s.total_cached_tokens || 0
  ).toLocaleString()} tokens cached`;
  els.kpiSecrets.textContent = String(totalThreats);
  els.kpiThreatsSub.textContent = `${s.secrets_redacted || 0} secrets vaulted • ${
    s.tools_blocked || 0
  } rogue tools blocked`;
  els.kpiLoops.textContent = String(s.loops_halted || 0);
  els.kpiRequests.textContent = `${s.total_requests || 0} turns • ${Math.round(
    s.avg_ttft_ms || 0
  )}ms TTFT • ${ttl.tracked_sessions || 0} TTL tracked`;

  // Sync policy inputs
  if (snap.policy) {
    els.polSurgeon.checked = Boolean(snap.policy.prefix_surgeon_enabled);
    els.polAnthropic.checked = Boolean(snap.policy.inject_anthropic_cache_control);
    els.polTtl.checked = Boolean(snap.policy.ttl_warmer_enabled);
    els.polVault.value = snap.policy.secret_vault_mode;
    els.polFirewall.value = snap.policy.tool_firewall_mode || "block";
    els.polBreaker.value = snap.policy.breaker_action;
    els.polRepeats.value = String(snap.policy.loop_repeat_threshold);
    els.polBudget.value = String(snap.policy.max_session_usd);
    els.polCascade.value = snap.policy.cascade_mode;
  }

  // Requests table
  const reqs = snap.requests || [];
  if (!reqs.length) {
    els.requestsBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No proxied agent traffic yet. Click <strong>Simulate Agent Attack &amp; Leak</strong> or point your agent at <code>http://127.0.0.1:8787</code>.</td></tr>`;
    state.selectedRequestId = null;
    renderXray(null);
  } else {
    if (!state.selectedRequestId || !reqs.some((r) => r.id === state.selectedRequestId)) {
      state.selectedRequestId = reqs[0].id;
    }
    els.requestsBody.innerHTML = reqs
      .map((r) => {
        const hitPct = r.prompt_tokens
          ? ((r.cached_tokens / r.prompt_tokens) * 100).toFixed(0)
          : "0";
        const pills = [];
        if (r.cache_miss_prevented) pills.push(`<span class="badge badge-heal">PREFIX HEALED</span>`);
        else if ((r.fixes_applied || []).length)
          pills.push(`<span class="badge badge-heal">${esc(r.fixes_applied.length)} FIX</span>`);
        if (r.secrets_redacted > 0)
          pills.push(`<span class="badge badge-leak">${r.secrets_redacted} LEAK BLOCKED</span>`);
        if (r.tools_blocked > 0)
          pills.push(`<span class="badge badge-leak">${r.tools_blocked} TOOL BLOCKED</span>`);
        if (r.breaker_action && r.breaker_action !== "allow")
          pills.push(`<span class="badge badge-breaker">BREAKER: ${esc(r.breaker_action.toUpperCase())}</span>`);
        if (!pills.length) pills.push(`<span class="badge">CLEAN</span>`);

        const costCell =
          r.provider === "ollama"
            ? `LOCAL ($0)`
            : `$${Number(r.saved_usd || 0).toFixed(4)}`;
        const overheadSub =
          r.proxy_overhead_ms > 0 ? `<br>+${Number(r.proxy_overhead_ms).toFixed(1)}ms proxy` : "";

        const selected = r.id === state.selectedRequestId ? "is-selected" : "";
        return `
          <tr class="${selected}" data-req-id="${r.id}" tabindex="0">
            <td><strong>${esc(r.target_model || r.original_model)}</strong><br><span class="mono-num">${esc(r.provider)} • ${esc(r.session_id)}</span></td>
            <td class="mono-num">${hitPct}%<br>${r.cached_tokens.toLocaleString()} / ${r.prompt_tokens.toLocaleString()}</td>
            <td class="mono-num">${costCell}</td>
            <td><div class="pill-group">${pills.join("")}</div></td>
            <td class="mono-num">${r.ttft_ms}ms${overheadSub}</td>
          </tr>`;
      })
      .join("");

    const selectedObj = reqs.find((r) => r.id === state.selectedRequestId) || reqs[0];
    renderXray(selectedObj);
  }

  // Incidents
  const incidents = snap.incidents || [];
  els.incidentCount.textContent = String(incidents.length);
  if (!incidents.length) {
    els.incidentList.innerHTML = `<li class="empty-item">No incidents recorded yet.</li>`;
  } else {
    els.incidentList.innerHTML = incidents
      .map(
        (inc) => `
        <li class="incident-item" data-severity="${esc(inc.severity)}">
          <div class="incident-head">
            <strong>${esc(inc.kind)}</strong>
            <span>${esc(String(inc.created_at || "").slice(11, 19))} UTC</span>
          </div>
          <p class="incident-body">${esc(inc.summary)}</p>
        </li>`
      )
      .join("");
  }
}

function authHeaders(extra = {}) {
  return state.adminToken
    ? { ...extra, "X-CacheSurgeon-Admin-Token": state.adminToken }
    : extra;
}

function updateReceiptHref() {
  if (!els.receiptLink) return;
  els.receiptLink.href = state.adminToken
    ? `/api/receipt?token=${encodeURIComponent(state.adminToken)}`
    : "/api/receipt";
}

function connectEvents() {
  if (state.eventSource) {
    state.eventSource.close();
  }
  const url = state.adminToken
    ? `/api/events?token=${encodeURIComponent(state.adminToken)}`
    : "/api/events";
  const source = new EventSource(url);
  state.eventSource = source;
  source.onmessage = (event) => {
    try {
      const payload = JSON.parse(event.data);
      if (payload.snapshot) {
        renderSnapshot(payload.snapshot);
      }
    } catch {
      // ignore malformed frame
    }
  };
}

async function fetchInitial() {
  updateReceiptHref();
  const res = await fetch("/api/metrics", { headers: authHeaders() });
  if (res.status === 401) {
    if (els.authDialog && !els.authDialog.open) {
      els.authDialog.showModal();
    }
    return false;
  }
  if (res.ok) {
    renderSnapshot(await res.json());
    connectEvents();
    return true;
  }
  return false;
}

function openModal(dialog, trigger) {
  state.lastTriggerEl = trigger;
  dialog.showModal();
}

function bindEvents() {
  els.requestsBody.addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-req-id]");
    if (!row || !state.snapshot) return;
    state.selectedRequestId = Number(row.dataset.reqId);
    renderSnapshot(state.snapshot);
  });

  els.requestsBody.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const row = e.target.closest("tr[data-req-id]");
    if (!row || !state.snapshot) return;
    e.preventDefault();
    state.selectedRequestId = Number(row.dataset.reqId);
    renderSnapshot(state.snapshot);
  });

  els.simulateBtn.addEventListener("click", async () => {
    els.simulateBtn.disabled = true;
    els.simulateBtn.textContent = "Running Live Attack & Cache Sim...";
    try {
      const res = await fetch("/api/demo/simulate", { method: "POST", headers: authHeaders() });
      if (res.ok) renderSnapshot(await res.json());
    } finally {
      els.simulateBtn.disabled = false;
      els.simulateBtn.textContent = "Simulate Agent Attack & Leak";
    }
  });

  els.resetBtn.addEventListener("click", async () => {
    const res = await fetch("/api/reset", { method: "POST", headers: authHeaders() });
    if (res.ok) renderSnapshot(await res.json());
  });

  els.policyForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const policy = {
      prefix_surgeon_enabled: els.polSurgeon.checked,
      relocate_timestamps: els.polSurgeon.checked,
      inject_anthropic_cache_control: els.polAnthropic.checked,
      ttl_warmer_enabled: els.polTtl.checked,
      secret_vault_mode: els.polVault.value,
      redact_pii: els.polVault.value !== "off",
      tool_firewall_mode: els.polFirewall.value,
      circuit_breaker_enabled: true,
      breaker_action: els.polBreaker.value,
      loop_repeat_threshold: Number(els.polRepeats.value) || 3,
      max_session_usd: Number(els.polBudget.value) || 5.0,
      cascade_mode: els.polCascade.value,
      cheap_cascade_model: "gpt-4.1-mini",
      local_fallback_model: "gemma4:e4b",
      local_speed_mode: "turbo",
    };
    const res = await fetch("/api/policies", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(policy),
    });
    if (res.ok) {
      renderSnapshot(await res.json());
      els.policySavedTag.textContent = "SAVED";
      setTimeout(() => {
        els.policySavedTag.textContent = "LIVE";
      }, 1400);
    }
  });

  els.connectBtn.addEventListener("click", () => openModal(els.connectDialog, els.connectBtn));
  els.licenseBtn.addEventListener("click", () => openModal(els.licenseDialog, els.licenseBtn));

  document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const dialog = document.getElementById(btn.dataset.closeDialog);
      if (dialog) dialog.close();
      if (state.lastTriggerEl) state.lastTriggerEl.focus();
    });
  });

  els.licenseForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await fetch("/api/license", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        license_key: els.licenseKeyInput.value.trim(),
        public_key_b64: els.licensePubInput.value.trim() || null,
      }),
    });
    const data = await res.json();
    if (data.license?.valid) {
      els.licenseFeedback.textContent = `Activated ${data.license.tier.toUpperCase()} license for ${data.license.org}.`;
      renderSnapshot(data.snapshot);
    } else {
      els.licenseFeedback.textContent = data.license?.error || "License verification failed.";
    }
  });

  if (els.authForm) {
    els.authForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      state.adminToken = els.authTokenInput.value.trim();
      sessionStorage.setItem("cachesurgeon_admin_token", state.adminToken);
      const ok = await fetchInitial();
      if (ok) {
        els.authFeedback.textContent = "";
        els.authDialog.close();
      } else {
        els.authFeedback.textContent = "Invalid admin token. Please check CACHESURGEON_ADMIN_TOKEN.";
      }
    });
  }
}

bindEvents();
fetchInitial();
