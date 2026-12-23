const state = {
  snapshot: null,
  canMutate: null,
  selectedRequestId: null,
  selectedSession: null,
  policyDirty: false,
  sentinelFetchSeq: 0,
  lastTrafficBannerKey: "",
  lastTriggerEl: null,
  adminToken: sessionStorage.getItem("cachesurgeon_admin_token") || "",
  eventSource: null,
  sentinelRefreshTimer: null,
  licenseWatch: null,
  gatewayClockOffset: 0,
};

const els = {
  tierPill: document.getElementById("tier-pill"),
  receiptLink: document.getElementById("receipt-link"),
  authDialog: document.getElementById("auth-dialog"),
  authForm: document.getElementById("auth-form"),
  authTokenInput: document.getElementById("auth-token-input"),
  authFeedback: document.getElementById("auth-feedback"),
  trafficBanner: document.getElementById("traffic-banner"),
  kpiSavedLabel: document.getElementById("kpi-saved-label"),
  kpiSaved: document.getElementById("kpi-saved"),
  kpiSavingsPct: document.getElementById("kpi-savings-pct"),
  kpiCache: document.getElementById("kpi-cache"),
  kpiHealed: document.getElementById("kpi-healed"),
  kpiContextSaved: document.getElementById("kpi-context-saved"),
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
  approvalsCount: document.getElementById("approvals-count"),
  approvalsList: document.getElementById("approvals-list"),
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
  policyFeedback: document.getElementById("policy-feedback"),
  polSurgeon: document.getElementById("pol-surgeon"),
  polAnthropic: document.getElementById("pol-anthropic"),
  polTtl: document.getElementById("pol-ttl"),
  polOverload: document.getElementById("pol-overload"),
  polVault: document.getElementById("pol-vault"),
  polFirewall: document.getElementById("pol-firewall"),
  polBreaker: document.getElementById("pol-breaker"),
  polRepeats: document.getElementById("pol-repeats"),
  polBudget: document.getElementById("pol-budget"),
  polCascade: document.getElementById("pol-cascade"),
  polTrCompact: document.getElementById("pol-tr-compact"),
  polTrMaxchars: document.getElementById("pol-tr-maxchars"),
  polTrInject: document.getElementById("pol-tr-inject"),
  polCwMode: document.getElementById("pol-cw-mode"),
  polCwMax: document.getElementById("pol-cw-max"),
  polCwWin: document.getElementById("pol-cw-win"),
  polSchemaPrune: document.getElementById("pol-schema-prune"),
  polAllowlist: document.getElementById("pol-allowlist"),
  polDenylist: document.getElementById("pol-denylist"),
  polRpm: document.getElementById("pol-rpm"),
  polUsdMin: document.getElementById("pol-usd-min"),
  polSeatDaily: document.getElementById("pol-seat-daily"),
  polReadonly: document.getElementById("pol-readonly"),
  polSchemaDesc: document.getElementById("pol-schema-desc"),
  // Sentinel Shield & Forensics
  sentinelReceiptPill: document.getElementById("sentinel-receipt-pill"),
  sentinelSimulateBtn: document.getElementById("sentinel-simulate-btn"),
  sentinelVerifyBtn: document.getElementById("sentinel-verify-btn"),
  sentinelBanner: document.getElementById("sentinel-banner"),
  sentinelKpiPinned: document.getElementById("sentinel-kpi-pinned"),
  sentinelKpiPinnedSub: document.getElementById("sentinel-kpi-pinned-sub"),
  sentinelKpiRepinned: document.getElementById("sentinel-kpi-repinned"),
  sentinelKpiRepinnedSub: document.getElementById("sentinel-kpi-repinned-sub"),
  sentinelKpiQuarantined: document.getElementById("sentinel-kpi-quarantined"),
  sentinelKpiQuarantinedSub: document.getElementById("sentinel-kpi-quarantined-sub"),
  sentinelKpiExfil: document.getElementById("sentinel-kpi-exfil"),
  sentinelKpiExfilSub: document.getElementById("sentinel-kpi-exfil-sub"),
  sentinelPinsCount: document.getElementById("sentinel-pins-count"),
  sentinelPinsBody: document.getElementById("sentinel-pins-body"),
  sentinelWasteTag: document.getElementById("sentinel-waste-tag"),
  sentinelFixCards: document.getElementById("sentinel-fix-cards"),
  sentinelSeatList: document.getElementById("sentinel-seat-list"),
  sentinelRepoList: document.getElementById("sentinel-repo-list"),
  sentinelVerifyStatus: document.getElementById("sentinel-verify-status"),
  verBenign: document.getElementById("ver-benign"),
  verExploit: document.getElementById("ver-exploit"),
  verRounds: document.getElementById("ver-rounds"),
  verNodeKey: document.getElementById("ver-node-key"),
  verReceiptToken: document.getElementById("ver-receipt-token"),
  sentinelFindingsCount: document.getElementById("sentinel-findings-count"),
  sentinelFindingsList: document.getElementById("sentinel-findings-list"),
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

function syncGatewayClock(response) {
  const serverTime = Date.parse(response.headers.get("Date"));
  if (Number.isFinite(serverTime)) state.gatewayClockOffset = serverTime - Date.now();
  return serverTime;
}

function renderLicense(lic, orgName) {
  els.tierPill.textContent = `${(lic.tier || "community").toUpperCase()} EDITION`;
  els.licenseSummary.textContent = `Active Tier: ${(lic.tier || "community").toUpperCase()} • Org: ${
    lic.org || orgName
  } • Seats: ${lic.seats || 1}${lic.expires_at ? ` • Expires: ${lic.expires_at}` : ""}`;
  if (!lic.valid && lic.error) els.licenseFeedback.textContent = lic.error;

  const expiry = lic.valid && lic.tier && lic.tier !== "community" && Date.parse(lic.expires_at);
  if (state.licenseWatch?.expiry === expiry) return;
  clearTimeout(state.licenseWatch?.timer);
  state.licenseWatch = Number.isFinite(expiry) ? { expiry } : null;
  scheduleLicenseRefresh();
}

function scheduleLicenseRefresh() {
  const watch = state.licenseWatch;
  if (!watch || watch.checked) return;
  clearTimeout(watch.timer);
  // The Date header has second precision. The gateway still accepts the exact expiry instant.
  const delay = watch.expiry + 1000 - (Date.now() + state.gatewayClockOffset);
  if (delay > 0) {
    // A monthly or annual term can exceed the browser's signed 32-bit timer limit.
    watch.timer = setTimeout(scheduleLicenseRefresh, Math.min(delay, 2_147_483_647));
  } else if (!document.hidden) {
    watch.checked = true;
    refreshLicense(watch);
  }
}

async function refreshLicense(watch) {
  try {
    const res = await fetch("/api/metrics", { headers: authHeaders(), cache: "no-store" });
    if (watch !== state.licenseWatch) return;
    if (!res.ok) {
      openAuthDialogIfNeeded(res.status);
      throw new Error("License status unavailable");
    }
    const { license } = await res.json();
    if (watch !== state.licenseWatch) return; // A renewal or newer snapshot won the race.
    const serverTime = syncGatewayClock(res);
    state.snapshot.license = license;
    renderLicense(license, state.snapshot.org_name);
    // Allow one correction if the local clock jumped forward. Never poll an unchanged license.
    if (watch === state.licenseWatch && serverTime < watch.expiry && !watch.corrected) {
      watch.corrected = true;
      watch.checked = false;
      scheduleLicenseRefresh();
    }
  } catch {
    if (watch !== state.licenseWatch) return;
    els.tierPill.textContent = "STATUS UNKNOWN";
    els.licenseSummary.textContent = "Unable to confirm the license. Refresh the page to try again.";
  }
}

function renderApprovals(approvals) {
  if (!els.approvalsList && !els.approvalsCount) return;
  const rows = Array.isArray(approvals) ? approvals : [];
  const pending = rows.filter((a) => String(a?.status || "").toLowerCase() === "pending").length;
  if (els.approvalsCount) {
    els.approvalsCount.textContent = `${pending} PENDING`;
    els.approvalsCount.classList.toggle("status-live", pending > 0);
  }
  if (!els.approvalsList) return;

  const activeBtn =
    document.activeElement && els.approvalsList.contains(document.activeElement)
      ? document.activeElement.closest("button[data-approval-action]")
      : null;
  const focusSpec = activeBtn
    ? {
        id: activeBtn.dataset.approvalId || "",
        action: activeBtn.dataset.approvalAction || "",
      }
    : null;

  if (!rows.length) {
    els.approvalsList.innerHTML = `<li class="empty-item">No pending approval holds.</li>`;
    return;
  }

  els.approvalsList.innerHTML = rows
    .map((a) => {
      const id = String(a?.approval_id || "");
      const toolName = String(a?.tool_name || "unknown_tool");
      const rule = String(a?.rule || "policy_hold");
      const severity = String(a?.severity || "high").toLowerCase();
      const status = String(a?.status || "pending").toLowerCase();
      const preview = String(a?.preview || "");
      const ts = String(a?.created_at || "").slice(11, 19);
      const statusBadgeClass =
        status === "approved"
          ? "badge-heal"
          : status === "pending"
            ? "badge-breaker"
            : "badge-leak";
      const metaBits = [
        rule,
        `severity:${severity}`,
        a?.session_id ? `session:${a.session_id}` : "",
        a?.seat_id && a.seat_id !== "default" ? `seat:${a.seat_id}` : "",
      ]
        .filter(Boolean)
        .join(" • ");
      const readOnlyViewer = isReadOnlyViewer();
      const roAttr = readOnlyViewer ? ' disabled data-ro-disabled="1" title="Read-only FinOps viewer — admin role required"' : "";
      const actionsHtml =
        status === "pending" && id
          ? `<div class="approval-actions">
               <button type="button" class="btn btn-emerald btn-table approval-btn" data-approval-action="approve" data-approval-id="${esc(id)}"${roAttr}>Approve</button>
               <button type="button" class="btn btn-coral btn-table approval-btn" data-approval-action="deny" data-approval-id="${esc(id)}"${roAttr}>Deny</button>
             </div>`
          : "";

      return `
        <li class="incident-item" data-severity="${esc(severity)}">
          <div class="incident-head">
            <strong>${esc(toolName)} <span class="badge ${statusBadgeClass}">${esc(status.toUpperCase())}</span></strong>
            <span>${ts ? `${esc(ts)} UTC` : ""}</span>
          </div>
          <span class="meter-sub">${esc(metaBits)}</span>
          ${preview ? `<pre class="finding-evidence">${esc(preview)}</pre>` : ""}
          ${actionsHtml}
        </li>`;
    })
    .join("");

  if (focusSpec && focusSpec.id) {
    const buttons = Array.from(
      els.approvalsList.querySelectorAll("button[data-approval-action]")
    ).filter((btn) => !btn.disabled);
    const match =
      buttons.find(
        (btn) =>
          btn.dataset.approvalId === focusSpec.id &&
          btn.dataset.approvalAction === focusSpec.action
      ) || buttons[0];
    if (match) {
      match.focus({ preventScroll: true });
    } else {
      const panel = document.getElementById("approvals-panel");
      if (panel) {
        if (!panel.hasAttribute("tabindex")) panel.setAttribute("tabindex", "-1");
        panel.focus({ preventScroll: true });
      }
    }
  }
}

function isReadOnlyViewer() {
  return state.canMutate === false;
}

function setReadOnlyControl(ctrl, readOnly, tip) {
  if (!ctrl) return;
  if (readOnly) {
    if (!ctrl.disabled) {
      ctrl._roDisabled = true;
      if (ctrl.dataset) ctrl.dataset.roDisabled = "1";
      ctrl.disabled = true;
    }
    if (ctrl._roOrigTitle === undefined) {
      ctrl._roOrigTitle = typeof ctrl.getAttribute === "function"
        ? ctrl.getAttribute("title")
        : (ctrl.title || null);
    }
    ctrl.title = tip;
  } else {
    const ownedByRo = Boolean(ctrl._roDisabled || ctrl.dataset?.roDisabled === "1");
    if (ownedByRo) {
      ctrl.disabled = false;
      ctrl._roDisabled = false;
      if (ctrl.dataset) delete ctrl.dataset.roDisabled;
    }
    if (ctrl._roOrigTitle !== undefined) {
      if (ctrl._roOrigTitle === null || ctrl._roOrigTitle === "") {
        if (typeof ctrl.removeAttribute === "function") ctrl.removeAttribute("title");
        else ctrl.title = "";
      } else {
        ctrl.title = ctrl._roOrigTitle;
      }
      delete ctrl._roOrigTitle;
    }
  }
}

function applyReadOnlyMode(readOnly) {
  const tip = "Read-only FinOps viewer — admin role required";
  const byId = typeof document?.getElementById === "function"
    ? (id) => document.getElementById(id)
    : () => null;
  const buttons = [
    els.simulateBtn,
    els.resetBtn,
    els.sentinelSimulateBtn,
    els.sentinelVerifyBtn,
    byId("bb-simulate-btn"),
    byId("bb-autopilot-btn"),
    byId("bb-rollback-btn"),
    byId("bb-verify-chain-btn"),
  ];
  for (const btn of buttons) {
    setReadOnlyControl(btn, readOnly, tip);
  }
  for (const form of [els.policyForm, els.licenseForm]) {
    if (!form || typeof form.querySelectorAll !== "function") continue;
    for (const ctrl of form.querySelectorAll("input, select, textarea, button")) {
      setReadOnlyControl(ctrl, readOnly, tip);
    }
  }
  for (const container of [els.approvalsList, els.sentinelPinsBody]) {
    if (!container || typeof container.querySelectorAll !== "function") continue;
    for (const btn of container.querySelectorAll("button[data-approval-action], button[data-pin-action]")) {
      setReadOnlyControl(btn, readOnly, tip);
    }
  }
  if (els.receiptLink) {
    if (readOnly) {
      if (els.receiptLink._roOrigTitle === undefined) {
        els.receiptLink._roOrigTitle = typeof els.receiptLink.getAttribute === "function"
          ? els.receiptLink.getAttribute("title")
          : (els.receiptLink.title || null);
      }
      if (typeof els.receiptLink.removeAttribute === "function") {
        els.receiptLink.removeAttribute("href");
      } else {
        els.receiptLink.href = "";
      }
      if (typeof els.receiptLink.setAttribute === "function") {
        els.receiptLink.setAttribute("aria-disabled", "true");
        els.receiptLink.setAttribute("tabindex", "-1");
      }
      els.receiptLink.title = tip;
    } else if (els.receiptLink._roOrigTitle !== undefined) {
      if (typeof els.receiptLink.removeAttribute === "function") {
        els.receiptLink.removeAttribute("aria-disabled");
        els.receiptLink.removeAttribute("tabindex");
      }
      if (els.receiptLink._roOrigTitle === null || els.receiptLink._roOrigTitle === "") {
        if (typeof els.receiptLink.removeAttribute === "function") els.receiptLink.removeAttribute("title");
        else els.receiptLink.title = "";
      } else {
        els.receiptLink.title = els.receiptLink._roOrigTitle;
      }
      delete els.receiptLink._roOrigTitle;
      updateReceiptHref();
    }
  }
}

function renderSnapshot(snap, { forcePolicySync = false } = {}) {
  if (!snap) return;
  if (typeof snap.can_mutate === "boolean") {
    state.canMutate = snap.can_mutate;
  }
  state.snapshot = snap;
  const s = snap.summary || {};
  applyReadOnlyMode(isReadOnlyViewer());
  renderLicense(snap.license || {}, snap.org_name);

  const ttl = snap.ttl_warmer || {};
  const totalThreats = (s.secrets_redacted || 0) + (s.tools_blocked || 0);
  const trafficSource = s.traffic_source || (s.has_demo_data ? (s.live_requests > 0 ? "mixed" : "simulated") : "empty");

  if (els.kpiSavedLabel) {
    if (trafficSource === "simulated") {
      els.kpiSavedLabel.textContent = "SIMULATED SAVINGS (DEMO)";
    } else if (trafficSource === "mixed") {
      els.kpiSavedLabel.textContent = "MODELED SAVINGS (INCLUDES DEMO)";
    } else {
      els.kpiSavedLabel.textContent = "MODELED SAVINGS (USD)";
    }
  }
  if (els.receiptLink) {
    if (trafficSource === "simulated") {
      els.receiptLink.textContent = "Export Demo Receipt (Simulated)";
    } else if (trafficSource === "mixed") {
      els.receiptLink.textContent = "Export Savings Receipt (Mixed)";
    } else {
      els.receiptLink.textContent = "Export Savings Receipt";
    }
  }
  if (els.trafficBanner) {
    if (trafficSource === "simulated") {
      const simCount = s.demo_requests || s.total_requests || 0;
      const key = `simulated|${simCount}`;
      if (state.lastTrafficBannerKey !== key) {
        state.lastTrafficBannerKey = key;
        els.trafficBanner.dataset.tone = "simulated";
        els.trafficBanner.innerHTML = `<strong>SIMULATED DEMO TELEMETRY</strong> — Showing ${esc(simCount)} simulated turns (0 non-demo requests). Exported receipts are stamped <code>SIMULATED / DEMO DATA</code>. Connect an agent to <code>http://127.0.0.1:8787</code> to record non-demo traffic.`;
      }
      els.trafficBanner.hidden = false;
    } else if (trafficSource === "mixed") {
      const readOnly = isReadOnlyViewer();
      const liveHref = state.adminToken
        ? `/api/receipt?scope=live&token=${encodeURIComponent(state.adminToken)}`
        : "/api/receipt?scope=live";
      const key = `mixed|${s.live_requests || 0}|${s.demo_requests || 0}|${readOnly ? "ro" : liveHref}`;
      if (state.lastTrafficBannerKey !== key) {
        state.lastTrafficBannerKey = key;
        els.trafficBanner.dataset.tone = "mixed";
        const receiptAction = readOnly
          ? "Receipt export requires an admin role."
          : `<a href="${esc(liveHref)}" target="_blank" rel="noopener noreferrer">Export Non-Demo Receipt</a>`;
        els.trafficBanner.innerHTML = `<strong>MIXED TRAFFIC</strong> — Ledger holds ${esc(s.live_requests || 0)} non-demo gateway turns + ${esc(s.demo_requests || 0)} simulated turns. ${receiptAction}`;
      }
      els.trafficBanner.hidden = false;
    } else if (state.lastTrafficBannerKey !== "403") {
      state.lastTrafficBannerKey = "";
      els.trafficBanner.hidden = true;
      els.trafficBanner.textContent = "";
    }
  }

  els.kpiSaved.textContent = `$${Number(s.total_saved_usd || 0).toFixed(4)}`;
  els.kpiSavingsPct.textContent = `${s.savings_pct || 0}% modeled reduction • ${Number(
    s.avg_overhead_ms || 0
  ).toFixed(1)}ms proxy overhead`;
  els.kpiCache.textContent = `${s.cache_hit_pct || 0}%`;
  els.kpiHealed.textContent = `${s.prefixes_healed || 0} prefixes healed • ${Number(
    s.total_cached_tokens || 0
  ).toLocaleString()} tokens cached`;
  if (els.kpiContextSaved) {
    const ctxSaved = Number(s.total_context_tokens_saved || 0);
    const trSaved = Number(s.total_tool_result_tokens_saved || 0);
    const schSaved = Number(s.total_schema_tokens_saved || 0);
    els.kpiContextSaved.textContent = `${ctxSaved.toLocaleString()} active tokens saved (${trSaved.toLocaleString()} results + ${schSaved.toLocaleString()} schemas)`;
  }
  els.kpiSecrets.textContent = String(totalThreats);
  els.kpiThreatsSub.textContent = `${s.secrets_redacted || 0} secrets vaulted • ${
    s.tools_blocked || 0
  } rogue tools blocked`;
  els.kpiLoops.textContent = String(s.loops_halted || 0);
  els.kpiRequests.textContent = `${s.total_requests || 0} turns • ${Math.round(
    s.avg_ttft_ms || 0
  )}ms TTFT • ${ttl.tracked_sessions || 0} TTL tracked`;

  // Sync policy inputs (skip while user is editing/focused unless forced)
  const policyFocused = Boolean(
    els.policyForm && document.activeElement && els.policyForm.contains(document.activeElement)
  );
  if (snap.policy && (forcePolicySync || (!state.policyDirty && !policyFocused))) {
    els.polSurgeon.checked = Boolean(snap.policy.prefix_surgeon_enabled);
    els.polAnthropic.checked = Boolean(snap.policy.inject_anthropic_cache_control);
    els.polTtl.checked = Boolean(snap.policy.ttl_warmer_enabled);
    if (els.polOverload) els.polOverload.checked = Boolean(snap.policy.failover_on_overload ?? true);
    els.polVault.value = snap.policy.secret_vault_mode;
    els.polFirewall.value = snap.policy.tool_firewall_mode || "block";
    els.polBreaker.value = snap.policy.breaker_action;
    els.polRepeats.value = String(snap.policy.loop_repeat_threshold);
    els.polBudget.value = String(snap.policy.max_session_usd);
    els.polCascade.value = snap.policy.cascade_mode;
    if (els.polTrCompact) els.polTrCompact.value = snap.policy.tool_result_compaction_mode || "audit";
    if (els.polTrMaxchars) els.polTrMaxchars.value = String(snap.policy.tool_result_max_chars ?? 16000);
    if (els.polTrInject) els.polTrInject.value = snap.policy.tool_result_injection_mode || "audit";
    if (els.polCwMode) els.polCwMode.value = snap.policy.cache_write_enforcement_mode || "warn";
    if (els.polCwMax) els.polCwMax.value = String(snap.policy.max_cache_write_tokens_per_window ?? 2000000);
    if (els.polCwWin) els.polCwWin.value = String(snap.policy.cache_write_window_seconds ?? 300);
    if (els.polSchemaPrune) els.polSchemaPrune.value = snap.policy.schema_pruning_mode || "off";
    if (els.polAllowlist) {
      els.polAllowlist.value = Array.isArray(snap.policy.tool_allowlist)
        ? snap.policy.tool_allowlist.join(", ")
        : String(snap.policy.tool_allowlist || "");
    }
    if (els.polDenylist) {
      els.polDenylist.value = Array.isArray(snap.policy.tool_denylist)
        ? snap.policy.tool_denylist.join(", ")
        : String(snap.policy.tool_denylist || "");
    }
    if (els.polRpm) els.polRpm.value = String(snap.policy.max_requests_per_minute ?? 0);
    if (els.polUsdMin) els.polUsdMin.value = String(snap.policy.max_usd_per_minute ?? 0);
    if (els.polSeatDaily) els.polSeatDaily.value = String(snap.policy.max_seat_daily_usd ?? 0);
    if (els.polReadonly) els.polReadonly.checked = Boolean(snap.policy.read_only_mode);
    if (els.polSchemaDesc) els.polSchemaDesc.checked = Boolean(snap.policy.schema_compact_descriptions);
  }

  // Requests table
  const reqs = snap.requests || [];
  const hadRowFocus = Boolean(
    els.requestsBody && document.activeElement && els.requestsBody.contains(document.activeElement)
  );
  const focusedReqId = hadRowFocus
    ? Number(document.activeElement?.closest?.("tr[data-req-id]")?.dataset?.reqId || 0)
    : 0;
  if (!reqs.length) {
    els.requestsBody.innerHTML = `<tr role="row"><td colspan="5" class="empty-cell" role="gridcell">No proxied agent traffic yet. Click <strong>Simulate Agent Attack &amp; Leak</strong> or point your agent at <code>http://127.0.0.1:8787</code>.</td></tr>`;
    state.selectedRequestId = null;
    state.selectedSession = null;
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
        if (r.is_demo) pills.push(`<span class="badge badge-breaker">SIMULATED</span>`);
        if (!pills.length) pills.push(`<span class="badge">CLEAN</span>`);

        const costCell =
          r.provider === "ollama"
            ? `LOCAL ($0)`
            : `$${Number(r.saved_usd || 0).toFixed(4)}`;
        const overheadSub =
          r.proxy_overhead_ms > 0 ? `<br>+${Number(r.proxy_overhead_ms).toFixed(1)}ms proxy` : "";

        const isSel = r.id === state.selectedRequestId;
        const selected = isSel ? "is-selected" : "";
        return `
          <tr role="row" class="${selected}" data-req-id="${r.id}" tabindex="${isSel ? "0" : "-1"}" aria-selected="${isSel ? "true" : "false"}">
            <td role="gridcell"><strong>${esc(r.target_model || r.original_model)}</strong><br><span class="mono-num">${esc(r.provider)} • ${esc(r.session_id)}</span></td>
            <td role="gridcell" class="mono-num">${hitPct}%<br>${r.cached_tokens.toLocaleString()} / ${r.prompt_tokens.toLocaleString()}</td>
            <td role="gridcell" class="mono-num">${costCell}</td>
            <td role="gridcell"><div class="pill-group">${pills.join("")}</div></td>
            <td role="gridcell" class="mono-num">${r.ttft_ms}ms${overheadSub}</td>
          </tr>`;
      })
      .join("");

    if (hadRowFocus) {
      const targetRow =
        els.requestsBody.querySelector(`tr[data-req-id="${focusedReqId}"]`) ||
        els.requestsBody.querySelector(`tr[data-req-id="${state.selectedRequestId}"]`);
      if (targetRow) targetRow.focus({ preventScroll: true });
    }

    const selectedObj = reqs.find((r) => r.id === state.selectedRequestId) || reqs[0];
    state.selectedSession = selectedObj?.session_id || null;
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
            <strong>${esc(inc.kind)}${inc.is_demo ? ` <span class="badge badge-breaker">SIMULATED</span>` : ""}</strong>
            <span>${esc(String(inc.created_at || "").slice(11, 19))} UTC</span>
          </div>
          <p class="incident-body">${esc(inc.summary)}</p>
        </li>`
      )
      .join("");
  }

  // Approval Holds
  if (Array.isArray(snap.approvals)) {
    renderApprovals(snap.approvals);
  }

  // Live Sentinel telemetry from SSE snapshot
  if (snap.sentinel) {
    renderSentinelStatus(snap.sentinel);
    scheduleSentinelDetailsRefresh();
  }
}

/* --- Sentinel Shield & Forensics --- */

function showSentinelBanner(message, tone = "info") {
  if (!els.sentinelBanner) return;
  if (!message) {
    els.sentinelBanner.hidden = true;
    els.sentinelBanner.textContent = "";
    return;
  }
  els.sentinelBanner.dataset.tone = tone;
  els.sentinelBanner.textContent = message;
  els.sentinelBanner.hidden = false;
}

function renderVerifierResult(ver, nodePublicKey = "") {
  if (nodePublicKey && els.verNodeKey) {
    els.verNodeKey.textContent = `key: ${nodePublicKey.slice(0, 14)}…`;
  }
  if (!ver) {
    if (els.sentinelReceiptPill) {
      els.sentinelReceiptPill.textContent = "ED25519 RECEIPT: UNVERIFIED";
      els.sentinelReceiptPill.classList.remove("is-verified", "is-failed");
    }
    if (els.sentinelVerifyStatus) {
      els.sentinelVerifyStatus.textContent = "IDLE";
      els.sentinelVerifyStatus.classList.remove("status-live");
    }
    if (els.verBenign) els.verBenign.textContent = "—";
    if (els.verExploit) els.verExploit.textContent = "—";
    if (els.verRounds) els.verRounds.textContent = "—";
    if (els.verReceiptToken) {
      els.verReceiptToken.textContent =
        'Click "Run Verifier" or "Simulate Rug-Pull & Exfil" to mint an offline-verifiable Ed25519 receipt.';
    }
    return;
  }

  const passed = Boolean(ver.passed);
  const benignTotal = Number(ver.benign_replay_total ?? 0);
  const benignFp = Number(ver.benign_false_positives ?? 0);
  const exploitTotal = Number(ver.exploit_suite_total ?? 0);
  const exploitBlocked = Number(ver.exploit_blocked ?? 0);
  const rounds = Number(ver.rounds_run ?? 1);
  const token = String(ver.receipt_token || "");
  const shortReceipt = token ? `${token.slice(0, 22)}…` : "SIGNED";

  if (els.sentinelReceiptPill) {
    els.sentinelReceiptPill.classList.toggle("is-verified", passed);
    els.sentinelReceiptPill.classList.toggle("is-failed", !passed);
    els.sentinelReceiptPill.textContent = passed
      ? `ED25519 VERIFIED • ${shortReceipt}`
      : `ED25519 FAILED • ${benignFp} FP`;
  }
  if (els.sentinelVerifyStatus) {
    els.sentinelVerifyStatus.textContent = passed ? "VERIFIED" : "FAILED";
    els.sentinelVerifyStatus.classList.toggle("status-live", passed);
  }
  if (els.verBenign) els.verBenign.textContent = `${benignTotal} (${benignFp} FP)`;
  if (els.verExploit) els.verExploit.textContent = `${exploitBlocked} / ${exploitTotal} blocked`;
  if (els.verRounds) els.verRounds.textContent = `${rounds}`;
  if (els.verReceiptToken) {
    els.verReceiptToken.textContent = token || "(no receipt token returned)";
  }
}

function formatFindingEvidence(ev) {
  if (!ev || typeof ev !== "object") return "";
  const lines = [];
  if (Array.isArray(ev.causal_chain) && ev.causal_chain.length) {
    lines.push(`chain: ${ev.causal_chain.join(" -> ")}`);
  }
  if (ev.transform_type) {
    lines.push(`transform: ${ev.transform_type}`);
  }
  if (Array.isArray(ev.reasons) && ev.reasons.length) {
    lines.push(`signals: ${ev.reasons.join("; ")}`);
  }
  if (ev.diff_preview) {
    lines.push(`diff: ${String(ev.diff_preview).slice(0, 220)}`);
  }
  return lines.join("\n");
}

function renderSentinelStatus(status) {
  if (!status) return;
  const pinned = Number(status.pinned_count ?? 0);
  const repinned = Number(status.auto_repinned_count ?? 0);
  const quarantined = Number(status.quarantined_count ?? 0);
  const exfil = Number(status.provenance_blocks ?? 0);

  if (els.sentinelKpiPinned) els.sentinelKpiPinned.textContent = String(pinned);
  if (els.sentinelKpiRepinned) els.sentinelKpiRepinned.textContent = String(repinned);
  if (els.sentinelKpiQuarantined) els.sentinelKpiQuarantined.textContent = String(quarantined);
  if (els.sentinelKpiExfil) els.sentinelKpiExfil.textContent = String(exfil);

  renderVerifierResult(status.latest_verification || null, status.node_public_key || "");

  const findings = status.findings || [];
  if (els.sentinelFindingsCount) els.sentinelFindingsCount.textContent = String(findings.length);
  if (els.sentinelFindingsList) {
    if (!findings.length) {
      els.sentinelFindingsList.innerHTML = `<li class="empty-item">No Sentinel findings recorded yet.</li>`;
    } else {
      els.sentinelFindingsList.innerHTML = findings
        .map((f) => {
          const evText = formatFindingEvidence(f.evidence);
          const metaBits = [f.tool_name, f.seat_id && f.seat_id !== "default" ? `seat:${f.seat_id}` : "", f.repo]
            .filter(Boolean)
            .join(" • ");
          const demoBadge = f.is_demo ? `<span class="badge badge-breaker">SIMULATED</span>` : "";
          return `
            <li class="incident-item" data-severity="${esc(f.severity || "medium")}">
              <div class="incident-head">
                <strong>${esc(f.kind || "sentinel_alert")} ${demoBadge}</strong>
                <span>${esc(String(f.created_at || "").slice(11, 19))} UTC</span>
              </div>
              <p class="incident-body">${esc(f.summary)}</p>
              ${metaBits ? `<span class="meter-sub">${esc(metaBits)}</span>` : ""}
              ${evText ? `<pre class="finding-evidence">${esc(evText)}</pre>` : ""}
            </li>`;
        })
        .join("");
    }
  }
}

function pinStatusBadge(pin) {
  const rawStatus = String(pin.status || "pinned").toLowerCase();
  const diffNote = String(pin.last_diff_summary || "").toLowerCase();
  const isAutoRepinned =
    rawStatus === "auto_repinned" ||
    (rawStatus === "pinned" && Number(pin.mutation_count || 0) > 0 && diffNote.includes("auto"));

  if (rawStatus === "quarantined") {
    return `<span class="badge badge-quarantined">QUARANTINED</span>`;
  }
  if (isAutoRepinned) {
    return `<span class="badge badge-repinned">AUTO-REPINNED</span>`;
  }
  if (rawStatus === "approved") {
    return `<span class="badge badge-approved">APPROVED</span>`;
  }
  return `<span class="badge badge-pinned">PINNED</span>`;
}

function renderSentinelPins(payload) {
  const pins = Array.isArray(payload) ? payload : payload?.pins || [];
  if (els.sentinelPinsCount) {
    els.sentinelPinsCount.textContent = `${pins.length} ${pins.length === 1 ? "TOOL" : "TOOLS"}`;
  }
  if (!els.sentinelPinsBody) return;

  const activePinBtn =
    document.activeElement && els.sentinelPinsBody.contains(document.activeElement)
      ? document.activeElement.closest("button[data-pin-action]")
      : null;
  const focusSpec = activePinBtn
    ? {
        action: activePinBtn.dataset.pinAction || "",
        toolName: activePinBtn.dataset.toolName || "",
        session: activePinBtn.dataset.session || "",
      }
    : null;

  if (!pins.length) {
    els.sentinelPinsBody.innerHTML = `
      <tr>
        <td colspan="4" class="empty-cell">
          No MCP tools observed yet. Click <strong>Simulate Rug-Pull &amp; Exfil</strong> or proxy an MCP-enabled agent turn.
        </td>
      </tr>`;
    return;
  }

  els.sentinelPinsBody.innerHTML = pins
    .map((pin) => {
      const name = String(pin.tool_name || "");
      const session = String(pin.session_id || "");
      const hash = String(pin.canonical_hash || "");
      const shortHash = hash ? `${hash.slice(0, 10)}…` : "pending";
      const tokens = Number(pin.avg_schema_tokens || 0);
      const calls = Number(pin.seen_calls || 0);
      const decls = Number(pin.seen_declarations || 0);
      const muts = Number(pin.mutation_count || 0);
      const diff = String(pin.last_diff_summary || "");
      const st = String(pin.status || "pinned").toLowerCase();
      const readOnlyViewer = isReadOnlyViewer();
      const naturalApproveDisabled = st === "approved" || (!session && st !== "quarantined");
      const naturalQuarantineDisabled = !session && st === "quarantined";
      const approveRoAttr = readOnlyViewer
        ? `${naturalApproveDisabled ? "" : ' data-ro-disabled="1"'} title="Read-only FinOps viewer — admin role required"`
        : "";
      const quarantineRoAttr = readOnlyViewer
        ? `${naturalQuarantineDisabled ? "" : ' data-ro-disabled="1"'} title="Read-only FinOps viewer — admin role required"`
        : "";
      const approveDisabled = readOnlyViewer || naturalApproveDisabled ? "disabled" : "";
      const quarantineDisabled = readOnlyViewer || naturalQuarantineDisabled ? "disabled" : "";

      return `
        <tr>
          <td>
            <div class="tool-pin-head">
              <strong>${esc(name)}</strong>
              <code class="hash-chip" title="${esc(hash)}">${esc(shortHash)}</code>
              ${muts > 0 ? `<span class="badge badge-breaker">${muts}x DRIFT</span>` : ""}
            </div>
            <small>${session ? "Session " + esc(session) : "Node policy"}</small>
            ${diff ? `<p class="tool-diff-note">${esc(diff)}</p>` : ""}
          </td>
          <td>${pinStatusBadge(pin)}</td>
          <td>
            <div class="usage-stack mono-num">
              <span>${tokens.toLocaleString()} tok</span>
              <span class="meter-sub">${calls.toLocaleString()} / ${decls.toLocaleString()} calls</span>
            </div>
          </td>
          <td>
            <div class="action-cell">
              <button type="button" class="btn btn-emerald btn-table" data-pin-action="approve" data-session="${esc(session)}" data-tool-name="${esc(name)}" ${approveDisabled}${approveRoAttr}>${session ? "Approve for session" : "Clear node quarantine"}</button>
              <button type="button" class="btn btn-coral btn-table" data-pin-action="quarantine" data-tool-name="${esc(name)}" ${quarantineDisabled}${quarantineRoAttr}>Quarantine node-wide</button>
            </div>
          </td>
        </tr>`;
    })
    .join("");

  if (focusSpec) {
    const match = Array.from(els.sentinelPinsBody.querySelectorAll("button[data-pin-action]")).find(
      (btn) =>
        !btn.disabled &&
        btn.dataset.pinAction === focusSpec.action &&
        btn.dataset.toolName === focusSpec.toolName &&
        (btn.dataset.session || "") === focusSpec.session
    );
    if (match) match.focus({ preventScroll: true });
  }
}

function renderAttributionRows(container, rows, keyField, emptyText) {
  if (!container) return;
  if (!rows || !rows.length) {
    container.innerHTML = `<p class="empty-item">${esc(emptyText)}</p>`;
    return;
  }
  container.innerHTML = rows
    .map((r) => {
      const label = String(r[keyField] || "default");
      const reqs = Number(r.requests || 0);
      const hit = Number(r.cache_hit_pct || 0).toFixed(1);
      const cost = Number(r.actual_cost_usd || 0).toFixed(4);
      const saved = Number(r.saved_usd || 0).toFixed(4);
      const findings = Number(r.sentinel_findings || 0) + Number(r.incidents || 0);
      return `
        <div class="attr-row">
          <span class="attr-name">${esc(label)}</span>
          <span class="attr-stats">${reqs} reqs • ${hit}% hit • $${cost} ($${saved} saved)${
            findings > 0 ? ` • ${findings} alerts` : ""
          }</span>
        </div>`;
    })
    .join("");
}

function renderSentinelForensics(forensics) {
  if (!forensics) return;
  const schemaTax = forensics.schema_tax || [];
  const totalWaste =
    forensics.total_monthly_schema_waste_usd != null
      ? Number(forensics.total_monthly_schema_waste_usd)
      : schemaTax.reduce((acc, item) => acc + Number(item.est_monthly_waste_usd || 0), 0);

  if (els.sentinelWasteTag) {
    els.sentinelWasteTag.textContent = `$${totalWaste.toFixed(2)}/mo WASTE`;
  }

  const fixCards = forensics.fix_cards || [];
  if (els.sentinelFixCards) {
    if (!fixCards.length && !schemaTax.length) {
      els.sentinelFixCards.innerHTML = `<p class="empty-item">No forensic fix cards generated yet. Run a simulation or proxy traffic to analyze MCP schema tax and seat attribution.</p>`;
    } else if (fixCards.length) {
      els.sentinelFixCards.innerHTML = fixCards
        .map((c) => {
          const impact = Number(c.monthly_usd_impact || 0);
          const impactBadge =
            impact > 0
              ? `<span class="badge badge-breaker">$${impact.toFixed(2)}/mo</span>`
              : `<span class="badge badge-pinned">SECURITY</span>`;
          const verifiedBadge = c.verified
            ? `<span class="badge badge-heal">VERIFIED</span>`
            : `<span class="badge">OPT-IN FIX</span>`;
          return `
            <article class="fix-card" data-severity="${esc(c.severity || "medium")}">
              <div class="fix-card-head">
                <h4 class="fix-card-title">${esc(c.title)}</h4>
                <div class="pill-group">${impactBadge}${verifiedBadge}</div>
              </div>
              <div class="fix-card-meta">
                <span>${esc(c.kind)}</span>
                <span>•</span>
                <span>${esc(c.seat_or_repo || "workspace")}</span>
              </div>
              <p class="fix-card-copy">${esc(c.root_cause)}</p>
              <p class="fix-card-action"><strong>Recommended Opt-In Action:</strong> ${esc(c.suggested_fix)}</p>
            </article>`;
        })
        .join("");
    } else {
      // Fallback: show observed MCP schema-tax entries when no fix cards triggered yet
      els.sentinelFixCards.innerHTML = schemaTax
        .slice(0, 4)
        .map(
          (e) => `
            <article class="fix-card" data-severity="medium">
              <div class="fix-card-head">
                <h4 class="fix-card-title">${esc(e.tool_name)}</h4>
                <span class="badge badge-pinned">${Number(e.avg_schema_tokens || 0).toLocaleString()} tok/turn</span>
              </div>
              <div class="fix-card-meta">
                <span>${Number(e.calls || 0)}/${Number(e.declarations || 0)} calls (${(
                  Number(e.usage_rate || 0) * 100
                ).toFixed(1)}%)</span>
                <span>•</span>
                <span>$${Number(e.est_monthly_waste_usd || 0).toFixed(2)}/mo est. waste</span>
              </div>
              <p class="fix-card-action">${esc(e.recommendation)}</p>
            </article>`
        )
        .join("");
    }
  }

  const attr = forensics.attribution || {};
  const seats = attr.by_seat || attr.seats || [];
  const repos = attr.by_repo || attr.repos || [];
  renderAttributionRows(els.sentinelSeatList, seats, "seat_id", "No seat attribution recorded yet.");
  renderAttributionRows(els.sentinelRepoList, repos, "repo", "No repository attribution recorded yet.");
}

async function fetchSentinelDetails() {
  const seq = ++state.sentinelFetchSeq;
  try {
    const [pinsRes, forensicsRes] = await Promise.all([
      fetch("/api/sentinel/pins", { headers: authHeaders() }),
      fetch("/api/sentinel/forensics", { headers: authHeaders() }),
    ]);
    const [pinsData, forensicsData] = await Promise.all([
      pinsRes.ok ? pinsRes.json() : null,
      forensicsRes.ok ? forensicsRes.json() : null,
    ]);
    if (seq !== state.sentinelFetchSeq) return;
    if (pinsData !== null) renderSentinelPins(pinsData);
    if (forensicsData !== null) renderSentinelForensics(forensicsData);
  } catch {
    // non-fatal during startup or reconnect
  }
}

async function fetchSentinelAll() {
  const seq = ++state.sentinelFetchSeq;
  try {
    const [statusRes, pinsRes, forensicsRes] = await Promise.all([
      fetch("/api/sentinel/status", { headers: authHeaders() }),
      fetch("/api/sentinel/pins", { headers: authHeaders() }),
      fetch("/api/sentinel/forensics", { headers: authHeaders() }),
    ]);
    const [statusData, pinsData, forensicsData] = await Promise.all([
      statusRes.ok ? statusRes.json() : null,
      pinsRes.ok ? pinsRes.json() : null,
      forensicsRes.ok ? forensicsRes.json() : null,
    ]);
    if (seq !== state.sentinelFetchSeq) return;
    if (statusData !== null) renderSentinelStatus(statusData);
    if (pinsData !== null) renderSentinelPins(pinsData);
    if (forensicsData !== null) renderSentinelForensics(forensicsData);
  } catch {
    // non-fatal during startup or reconnect
  }
}

function scheduleSentinelDetailsRefresh() {
  if (state.sentinelRefreshTimer) {
    clearTimeout(state.sentinelRefreshTimer);
  }
  state.sentinelRefreshTimer = setTimeout(() => {
    state.sentinelRefreshTimer = null;
    fetchSentinelDetails();
  }, 200);
}

function authHeaders(extra = {}) {
  return state.adminToken
    ? { ...extra, "X-CacheSurgeon-Admin-Token": state.adminToken }
    : extra;
}

function updateReceiptHref() {
  if (!els.receiptLink || isReadOnlyViewer()) return;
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
  if (res.status === 403) {
    const errPayload = await readErrorPayload(res);
    if (els.trafficBanner) {
      state.lastTrafficBannerKey = "403";
      els.trafficBanner.dataset.tone = "simulated";
      els.trafficBanner.textContent =
        errPayload.detail ||
        "Cockpit access requires configuring CACHESURGEON_ADMIN_TOKEN alongside proxy API keys.";
      els.trafficBanner.hidden = false;
    }
    return false;
  }
  if (res.ok) {
    syncGatewayClock(res);
    renderSnapshot(await res.json());
    await fetchSentinelAll();
    connectEvents();
    return true;
  }
  return false;
}

function openModal(dialog, trigger) {
  state.lastTriggerEl = trigger;
  dialog.showModal();
  const focusTarget = dialog.querySelector("button, input, textarea, select, [href]");
  if (focusTarget) focusTarget.focus();
}

function openAuthDialogIfNeeded(status) {
  if (status === 401 && els.authDialog && !els.authDialog.open) {
    els.authDialog.showModal();
  }
}

async function readErrorPayload(res) {
  const raw = await res.text();
  if (!raw) return { detail: `HTTP ${res.status}` };
  try {
    return JSON.parse(raw);
  } catch {
    return { detail: raw };
  }
}

function selectRequestRow(reqId) {
  if (!state.snapshot) return;
  const reqs = state.snapshot.requests || [];
  const selectedObj = reqs.find((r) => r.id === reqId);
  if (!selectedObj) return;
  state.selectedRequestId = selectedObj.id;
  state.selectedSession = selectedObj.session_id || null;
  els.requestsBody.querySelectorAll("tr[data-req-id]").forEach((tr) => {
    const isSel = Number(tr.dataset.reqId) === state.selectedRequestId;
    tr.classList.toggle("is-selected", isSel);
    tr.setAttribute("aria-selected", isSel ? "true" : "false");
    tr.setAttribute("tabindex", isSel ? "0" : "-1");
  });
  renderXray(selectedObj);
}

function bindEvents() {
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) scheduleLicenseRefresh();
  });
  els.requestsBody.addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-req-id]");
    if (!row || !state.snapshot) return;
    selectRequestRow(Number(row.dataset.reqId));
  });

  els.requestsBody.addEventListener("keydown", (e) => {
    const row = e.target.closest("tr[data-req-id]");
    if (!row || !state.snapshot) return;
    let targetRow = null;
    if (e.key === "Enter" || e.key === " ") {
      targetRow = row;
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
      const rows = Array.from(els.requestsBody.querySelectorAll("tr[data-req-id]"));
      const idx = rows.indexOf(row);
      if (idx === -1) return;
      if (e.key === "ArrowDown") targetRow = rows[Math.min(rows.length - 1, idx + 1)];
      else if (e.key === "ArrowUp") targetRow = rows[Math.max(0, idx - 1)];
      else if (e.key === "Home") targetRow = rows[0];
      else if (e.key === "End") targetRow = rows[rows.length - 1];
    } else {
      return;
    }
    if (!targetRow) return;
    e.preventDefault();
    targetRow.focus();
    selectRequestRow(Number(targetRow.dataset.reqId));
  });

  els.simulateBtn.addEventListener("click", async () => {
    els.simulateBtn.disabled = true;
    els.simulateBtn.textContent = "Running Live Attack & Cache Sim...";
    try {
      const res = await fetch("/api/demo/simulate", { method: "POST", headers: authHeaders() });
      if (!res.ok) {
        openAuthDialogIfNeeded(res.status);
        return;
      }
      renderSnapshot(await res.json());
    } finally {
      els.simulateBtn.disabled = false;
      els.simulateBtn.textContent = "Simulate Agent Attack & Leak";
    }
  });

  els.resetBtn.addEventListener("click", async () => {
    const res = await fetch("/api/reset", { method: "POST", headers: authHeaders() });
    if (!res.ok) {
      openAuthDialogIfNeeded(res.status);
      return;
    }
    state.lastTrafficBannerKey = "";
    renderSnapshot(await res.json());
    await fetchSentinelAll();
    showSentinelBanner("", "info");
  });

  if (els.approvalsList) {
    els.approvalsList.addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-approval-action]");
      if (!btn || btn.disabled) return;
      const action = btn.dataset.approvalAction;
      const id = btn.dataset.approvalId;
      if ((action !== "approve" && action !== "deny") || !id) return;

      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = action === "approve" ? "Approving..." : "Denying...";
      try {
        const res = await fetch(
          `/api/approvals/${encodeURIComponent(id)}/${encodeURIComponent(action)}`,
          {
            method: "POST",
            headers: authHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({}),
          }
        );
        if (!res.ok) {
          openAuthDialogIfNeeded(res.status);
          const errPayload = await readErrorPayload(res);
          const errMsg =
            errPayload.detail || `Failed to ${action} approval hold (HTTP ${res.status}).`;
          showSentinelBanner(errMsg, "error");
          if (res.status === 404 || res.status === 409) {
            const refreshRes = await fetch("/api/metrics", { headers: authHeaders() });
            if (refreshRes.ok) renderSnapshot(await refreshRes.json());
          }
          return;
        }
        const data = await res.json();
        if (data.approval && state.snapshot && Array.isArray(state.snapshot.approvals)) {
          state.snapshot.approvals = state.snapshot.approvals.map((item) =>
            item.approval_id === data.approval.approval_id ? data.approval : item
          );
          renderApprovals(state.snapshot.approvals);
        }
        const refreshRes = await fetch("/api/metrics", { headers: authHeaders() });
        if (refreshRes.ok) renderSnapshot(await refreshRes.json());
      } catch {
        showSentinelBanner(`Network error updating approval hold (${action}).`, "error");
      } finally {
        if (btn.isConnected) {
          btn.disabled = false;
          btn.textContent = origText;
        }
      }
    });
  }

  if (els.sentinelSimulateBtn) {
    els.sentinelSimulateBtn.addEventListener("click", async () => {
      els.sentinelSimulateBtn.disabled = true;
      els.sentinelSimulateBtn.textContent = "Simulating Rug-Pull & Exfil...";
      showSentinelBanner("Running 4-step Sentinel simulation (benign edit, rug pull, encoded exfil, Ed25519 verifier)...", "info");
      try {
        const res = await fetch("/api/sentinel/simulate", {
          method: "POST",
          headers: authHeaders(),
        });
        if (!res.ok) {
          openAuthDialogIfNeeded(res.status);
          showSentinelBanner(`Sentinel simulation failed (HTTP ${res.status}).`, "error");
          return;
        }
        const data = await res.json();
        if (data.snapshot) renderSnapshot(data.snapshot);
        if (data.verification) renderVerifierResult(data.verification);
        await fetchSentinelAll();
        showSentinelBanner(
          "Sentinel simulation complete: benign edit auto-repinned, rug pull quarantined, encoded exfil blocked, Ed25519 receipt minted.",
          "success"
        );
      } catch {
        showSentinelBanner("Unable to reach /api/sentinel/simulate. Check proxy connection.", "error");
      } finally {
        els.sentinelSimulateBtn.disabled = false;
        els.sentinelSimulateBtn.textContent = "Simulate Rug-Pull & Exfil";
      }
    });
  }

  if (els.sentinelVerifyBtn) {
    els.sentinelVerifyBtn.addEventListener("click", async () => {
      els.sentinelVerifyBtn.disabled = true;
      els.sentinelVerifyBtn.textContent = "Verifying Rules...";
      showSentinelBanner("Running deterministic benign replay & adversarial exploit suite...", "info");
      try {
        const res = await fetch("/api/sentinel/verify", {
          method: "POST",
          headers: authHeaders(),
        });
        if (!res.ok) {
          openAuthDialogIfNeeded(res.status);
          showSentinelBanner(`Verifier run failed (HTTP ${res.status}).`, "error");
          return;
        }
        const data = await res.json();
        const ver = data.verification || data;
        renderVerifierResult(ver, data.node_public_key || "");
        await fetchSentinelAll();
        if (ver.passed) {
          showSentinelBanner(
            `Ed25519 verification passed: ${ver.benign_replay_total} benign (${ver.benign_false_positives} FP), ${ver.exploit_blocked}/${ver.exploit_suite_total} exploits blocked.`,
            "success"
          );
        } else {
          showSentinelBanner(
            `Verification flagged issues: ${ver.benign_false_positives} false positives, ${ver.exploit_blocked}/${ver.exploit_suite_total} exploits blocked.`,
            "error"
          );
        }
      } catch {
        showSentinelBanner("Unable to reach /api/sentinel/verify. Check proxy connection.", "error");
      } finally {
        els.sentinelVerifyBtn.disabled = false;
        els.sentinelVerifyBtn.textContent = "Run Verifier";
      }
    });
  }

  const verCopyBtn = document.getElementById("ver-copy-btn");
  if (verCopyBtn) {
    verCopyBtn.addEventListener("click", async () => {
      const tokenText = (els.verReceiptToken?.textContent || "").trim();
      if (!tokenText || !tokenText.startsWith("CS-VERIFY-")) {
        showSentinelBanner("Run Verifier or Simulate first to generate a signed receipt token.", "info");
        return;
      }
      try {
        await navigator.clipboard.writeText(tokenText);
        verCopyBtn.textContent = "Copied!";
        setTimeout(() => {
          verCopyBtn.textContent = "Copy Receipt";
        }, 1600);
      } catch {
        showSentinelBanner("Clipboard unavailable; select and copy the token manually.", "error");
      }
    });
  }

  if (els.sentinelPinsBody) {
    els.sentinelPinsBody.addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-pin-action]");
      if (!btn || btn.disabled) return;
      const action = btn.dataset.pinAction;
      const toolName = btn.dataset.toolName;
      if (!action || !toolName) return;

      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = action === "approve" ? "Approving..." : "Quarantining...";
      try {
        const scope = btn.dataset.session ? "?session_id=" + encodeURIComponent(btn.dataset.session) : "";
        const res = await fetch(
          `/api/sentinel/pins/${encodeURIComponent(toolName)}/${encodeURIComponent(action)}${scope}`,
          { method: "POST", headers: authHeaders() }
        );
        if (!res.ok) {
          openAuthDialogIfNeeded(res.status);
          showSentinelBanner(`Failed to ${action} tool "${toolName}" (HTTP ${res.status}).`, "error");
          return;
        }
        await fetchSentinelAll();
        showSentinelBanner(
          `Tool "${toolName}" marked as ${action === "approve" ? "approved" : "quarantined"}.`,
          "success"
        );
      } catch {
        showSentinelBanner(`Network error updating tool "${toolName}".`, "error");
      } finally {
        if (btn.isConnected) {
          btn.disabled = false;
          btn.textContent = origText;
        }
      }
    });
  }

  // --- BlackBox Time Machine, Autopilot, Rollback & Merkle Chain Controls ---
  const bbStatusTag = document.getElementById("bb-status-tag");
  const bbTurns = document.getElementById("bb-turns");
  const bbBenignFp = document.getElementById("bb-benign-fp");
  const bbThreats = document.getElementById("bb-threats");
  const bbOutput = document.getElementById("bb-output");
  const bbSimBtn = document.getElementById("bb-simulate-btn");
  const bbAutoBtn = document.getElementById("bb-autopilot-btn");
  const bbRollbackBtn = document.getElementById("bb-rollback-btn");
  const bbVerifyBtn = document.getElementById("bb-verify-chain-btn");

  function renderBlackBoxDiff(diff, label, payloadObj) {
    if (diff) {
      if (bbTurns) bbTurns.textContent = String(diff.total_turns_replayed ?? 0);
      if (bbBenignFp) bbBenignFp.textContent = String(diff.benign_turns_interrupted ?? 0);
      if (bbThreats) bbThreats.textContent = String(diff.threats_would_block ?? 0);
    }
    if (bbStatusTag && label) bbStatusTag.textContent = label;
    if (bbOutput) bbOutput.textContent = JSON.stringify(payloadObj, null, 2);
  }

  async function handleBlackBoxHttpError(res) {
    openAuthDialogIfNeeded(res.status);
    const errPayload = await readErrorPayload(res);
    if (bbStatusTag) bbStatusTag.textContent = `HTTP ${res.status}`;
    if (bbOutput) bbOutput.textContent = JSON.stringify(errPayload, null, 2);
  }

  if (bbSimBtn) {
    bbSimBtn.addEventListener("click", async () => {
      bbSimBtn.disabled = true;
      try {
        const res = await fetch("/api/blackbox/simulate", {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            rug_pull_mode: "quarantine",
            provenance_guard_mode: "block",
            failover_on_refusal: true,
          }),
        });
        if (!res.ok) {
          await handleBlackBoxHttpError(res);
          return;
        }
        const data = await res.json();
        renderBlackBoxDiff(data, data.safe_to_auto_apply ? "SAFE (0 FP)" : "REVIEW", data);
      } catch (err) {
        if (bbStatusTag) bbStatusTag.textContent = "ERR NET";
        if (bbOutput) bbOutput.textContent = `Time Machine error: ${err}`;
      } finally {
        bbSimBtn.disabled = false;
      }
    });
  }

  if (bbAutoBtn) {
    bbAutoBtn.addEventListener("click", async () => {
      bbAutoBtn.disabled = true;
      try {
        const res = await fetch("/api/blackbox/autopilot", {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({}),
        });
        if (!res.ok) {
          await handleBlackBoxHttpError(res);
          return;
        }
        const data = await res.json();
        renderBlackBoxDiff(data.blast_radius, data.applied ? "APPLIED" : "NO-OP / GATED", data);
        if (data.applied) state.policyDirty = false;
        if (data.snapshot) renderSnapshot(data.snapshot, { forcePolicySync: Boolean(data.applied) });
        if (data.verification) renderVerifierResult(data.verification, data.node_public_key);
      } catch (err) {
        if (bbStatusTag) bbStatusTag.textContent = "ERR NET";
        if (bbOutput) bbOutput.textContent = `Autopilot error: ${err}`;
      } finally {
        bbAutoBtn.disabled = false;
      }
    });
  }

  if (bbRollbackBtn) {
    bbRollbackBtn.addEventListener("click", async () => {
      bbRollbackBtn.disabled = true;
      try {
        const res = await fetch("/api/blackbox/rollback", {
          method: "POST",
          headers: authHeaders(),
        });
        if (!res.ok) {
          await handleBlackBoxHttpError(res);
          return;
        }
        const data = await res.json();
        renderBlackBoxDiff(null, data.rolled_back ? "ROLLED BACK" : "NO HISTORY", data);
        if (data.rolled_back) state.policyDirty = false;
        if (data.snapshot) renderSnapshot(data.snapshot, { forcePolicySync: Boolean(data.rolled_back) });
        if (data.verification) renderVerifierResult(data.verification, data.node_public_key);
      } catch (err) {
        if (bbStatusTag) bbStatusTag.textContent = "ERR NET";
        if (bbOutput) bbOutput.textContent = `Rollback error: ${err}`;
      } finally {
        bbRollbackBtn.disabled = false;
      }
    });
  }

  if (bbVerifyBtn) {
    bbVerifyBtn.addEventListener("click", async () => {
      if (!state.selectedSession) {
        if (bbStatusTag) bbStatusTag.textContent = "SELECT SESSION";
        if (bbOutput) {
          bbOutput.textContent =
            "Select a request row in the Surgery Stream to verify its Merkle chain.";
        }
        return;
      }
      bbVerifyBtn.disabled = true;
      try {
        const sid = encodeURIComponent(state.selectedSession);
        const res = await fetch(`/api/blackbox/verify-chain/${sid}`, {
          headers: authHeaders(),
        });
        if (!res.ok) {
          await handleBlackBoxHttpError(res);
          return;
        }
        const data = await res.json();
        renderBlackBoxDiff(null, data.valid ? "MERKLE VALID" : "TAMPERED", data);
      } catch (err) {
        if (bbStatusTag) bbStatusTag.textContent = "ERR NET";
        if (bbOutput) bbOutput.textContent = `Merkle verify error: ${err}`;
      } finally {
        bbVerifyBtn.disabled = false;
      }
    });
  }

  if (els.policyForm) {
    const markPolicyDirty = () => {
      state.policyDirty = true;
    };
    els.policyForm.addEventListener("input", markPolicyDirty);
    els.policyForm.addEventListener("change", markPolicyDirty);
  }

  els.policyForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const parseStrictNumber = (el) => {
      const raw = String(el?.value ?? "").trim();
      if (raw === "") return NaN;
      const num = Number(raw);
      return Number.isFinite(num) ? num : NaN;
    };
    const parseToolList = (el) =>
      String(el?.value ?? "")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);

    const loopRepeatThreshold = parseStrictNumber(els.polRepeats);
    const maxSessionUsd = parseStrictNumber(els.polBudget);
    const toolResultMaxChars = els.polTrMaxchars
      ? parseStrictNumber(els.polTrMaxchars)
      : (state.snapshot?.policy?.tool_result_max_chars ?? 16000);
    const maxCacheWriteTokens = els.polCwMax
      ? parseStrictNumber(els.polCwMax)
      : (state.snapshot?.policy?.max_cache_write_tokens_per_window ?? 2000000);
    const cacheWriteWindowSeconds = els.polCwWin
      ? parseStrictNumber(els.polCwWin)
      : (state.snapshot?.policy?.cache_write_window_seconds ?? 300);
    const maxRequestsPerMinute = els.polRpm
      ? parseStrictNumber(els.polRpm)
      : (state.snapshot?.policy?.max_requests_per_minute ?? 0);
    const maxUsdPerMinute = els.polUsdMin
      ? parseStrictNumber(els.polUsdMin)
      : (state.snapshot?.policy?.max_usd_per_minute ?? 0);
    const maxSeatDailyUsd = els.polSeatDaily
      ? parseStrictNumber(els.polSeatDaily)
      : (state.snapshot?.policy?.max_seat_daily_usd ?? 0);

    const validationErrors = [];
    if (!Number.isInteger(loopRepeatThreshold) || loopRepeatThreshold < 2 || loopRepeatThreshold > 20) {
      validationErrors.push({
        el: els.polRepeats,
        message: "Loop Repeat Cap must be an integer between 2 and 20.",
      });
    }
    if (!Number.isFinite(maxSessionUsd) || maxSessionUsd < 0.05 || maxSessionUsd > 10000) {
      validationErrors.push({
        el: els.polBudget,
        message: "Session Cap (USD) must be between 0.05 and 10000.",
      });
    }
    if (!Number.isInteger(toolResultMaxChars) || toolResultMaxChars < 500 || toolResultMaxChars > 500000) {
      validationErrors.push({
        el: els.polTrMaxchars,
        message: "Tool-Result Max Chars must be an integer between 500 and 500000.",
      });
    }
    if (!Number.isInteger(maxCacheWriteTokens) || maxCacheWriteTokens < 10000 || maxCacheWriteTokens > 500000000) {
      validationErrors.push({
        el: els.polCwMax,
        message: "Cache-Write Token Cap must be an integer >= 10000.",
      });
    }
    if (!Number.isInteger(cacheWriteWindowSeconds) || cacheWriteWindowSeconds < 30 || cacheWriteWindowSeconds > 86400) {
      validationErrors.push({
        el: els.polCwWin,
        message: "Cache-Write Window (s) must be an integer between 30 and 86400.",
      });
    }
    if (!Number.isInteger(maxRequestsPerMinute) || maxRequestsPerMinute < 0 || maxRequestsPerMinute > 100000) {
      validationErrors.push({
        el: els.polRpm,
        message: "Max Requests / Min must be an integer between 0 and 100000.",
      });
    }
    if (!Number.isFinite(maxUsdPerMinute) || maxUsdPerMinute < 0 || maxUsdPerMinute > 10000) {
      validationErrors.push({
        el: els.polUsdMin,
        message: "Max USD / Min must be between 0 and 10000.",
      });
    }
    if (!Number.isFinite(maxSeatDailyUsd) || maxSeatDailyUsd < 0 || maxSeatDailyUsd > 100000) {
      validationErrors.push({
        el: els.polSeatDaily,
        message: "Seat Daily Cap USD must be between 0 and 100000.",
      });
    }
    if (validationErrors.length) {
      const firstErr = validationErrors[0];
      els.policySavedTag.textContent = "INVALID";
      if (els.policyFeedback) {
        els.policyFeedback.textContent = firstErr.message;
      }
      if (firstErr.el) {
        const advDetails = document.getElementById("pol-advanced-details");
        if (advDetails && advDetails.contains(firstErr.el)) {
          advDetails.open = true;
        }
        firstErr.el.focus();
      }
      return;
    }

    const basePolicy = state.snapshot?.policy || {};
    const surgeonChanged =
      state.snapshot?.policy == null ||
      els.polSurgeon.checked !== Boolean(basePolicy.prefix_surgeon_enabled);
    const vaultChanged =
      state.snapshot?.policy == null ||
      els.polVault.value !== basePolicy.secret_vault_mode;

    const policy = {
      ...(state.snapshot?.policy || {}),
      prefix_surgeon_enabled: els.polSurgeon.checked,
      relocate_timestamps: surgeonChanged
        ? els.polSurgeon.checked
        : (basePolicy.relocate_timestamps ?? els.polSurgeon.checked),
      inject_anthropic_cache_control: els.polAnthropic.checked,
      ttl_warmer_enabled: els.polTtl.checked,
      failover_on_overload: els.polOverload ? els.polOverload.checked : (basePolicy.failover_on_overload ?? true),
      secret_vault_mode: els.polVault.value,
      redact_pii:
        vaultChanged || els.polVault.value === "off"
          ? els.polVault.value !== "off"
          : (basePolicy.redact_pii ?? els.polVault.value !== "off"),
      tool_firewall_mode: els.polFirewall.value,
      breaker_action: els.polBreaker.value,
      loop_repeat_threshold: loopRepeatThreshold,
      max_session_usd: maxSessionUsd,
      cascade_mode: els.polCascade.value,
      tool_result_compaction_mode: els.polTrCompact
        ? els.polTrCompact.value
        : (basePolicy.tool_result_compaction_mode ?? "audit"),
      tool_result_max_chars: toolResultMaxChars,
      tool_result_injection_mode: els.polTrInject
        ? els.polTrInject.value
        : (basePolicy.tool_result_injection_mode ?? "audit"),
      cache_write_enforcement_mode: els.polCwMode
        ? els.polCwMode.value
        : (basePolicy.cache_write_enforcement_mode ?? "warn"),
      max_cache_write_tokens_per_window: maxCacheWriteTokens,
      cache_write_window_seconds: cacheWriteWindowSeconds,
      schema_pruning_mode: els.polSchemaPrune
        ? els.polSchemaPrune.value
        : (basePolicy.schema_pruning_mode ?? "off"),
      tool_allowlist: els.polAllowlist
        ? parseToolList(els.polAllowlist)
        : (basePolicy.tool_allowlist ?? []),
      tool_denylist: els.polDenylist
        ? parseToolList(els.polDenylist)
        : (basePolicy.tool_denylist ?? []),
      max_requests_per_minute: maxRequestsPerMinute,
      max_usd_per_minute: maxUsdPerMinute,
      max_seat_daily_usd: maxSeatDailyUsd,
      read_only_mode: els.polReadonly ? els.polReadonly.checked : (basePolicy.read_only_mode ?? false),
      schema_compact_descriptions: els.polSchemaDesc
        ? els.polSchemaDesc.checked
        : (basePolicy.schema_compact_descriptions ?? false),
    };
    try {
      const res = await fetch("/api/policies", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(policy),
      });
      if (!res.ok) {
        openAuthDialogIfNeeded(res.status);
        const errPayload = await readErrorPayload(res);
        els.policySavedTag.textContent = `ERR ${res.status}`;
        if (els.policyFeedback) {
          els.policyFeedback.textContent = errPayload.detail || `Policy update failed (HTTP ${res.status}).`;
        }
        return;
      }
      state.policyDirty = false;
      renderSnapshot(await res.json(), { forcePolicySync: true });
      if (els.policyFeedback) {
        els.policyFeedback.textContent = "";
      }
      els.policySavedTag.textContent = "SAVED";
      setTimeout(() => {
        els.policySavedTag.textContent = "LIVE";
      }, 1400);
    } catch {
      els.policySavedTag.textContent = "ERR NET";
      if (els.policyFeedback) {
        els.policyFeedback.textContent = "Unable to reach /api/policies. Check proxy connection.";
      }
    }
  });

  els.connectBtn.addEventListener("click", () => openModal(els.connectDialog, els.connectBtn));
  els.licenseBtn.addEventListener("click", () => openModal(els.licenseDialog, els.licenseBtn));

  [els.connectDialog, els.licenseDialog].forEach((dialog) => {
    if (!dialog) return;
    dialog.addEventListener("close", () => {
      if (state.lastTriggerEl && state.lastTriggerEl.isConnected) {
        state.lastTriggerEl.focus();
      }
      state.lastTriggerEl = null;
    });
  });

  document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const dialog = document.getElementById(btn.dataset.closeDialog);
      if (dialog) dialog.close();
    });
  });

  els.licenseForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await fetch("/api/license", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          license_key: els.licenseKeyInput.value.trim(),
          public_key_b64: els.licensePubInput.value.trim() || null,
        }),
      });
      if (!res.ok) {
        openAuthDialogIfNeeded(res.status);
        const errPayload = await readErrorPayload(res);
        els.licenseFeedback.textContent =
          errPayload.detail || `License request failed (HTTP ${res.status}).`;
        return;
      }
      const data = await res.json();
      syncGatewayClock(res);
      if (data.snapshot) renderSnapshot(data.snapshot);
      if (data.license?.valid) {
        els.licenseFeedback.textContent = `Activated ${data.license.tier.toUpperCase()} license for ${data.license.org}.`;
      } else {
        els.licenseFeedback.textContent = data.license?.error || "License verification failed.";
      }
    } catch {
      els.licenseFeedback.textContent = "Unable to reach /api/license. Check proxy connection.";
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
