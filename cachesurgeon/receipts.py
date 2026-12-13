"""Printable Executive ROI & Security Compliance Receipt generator."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any


def render_executive_receipt_html(
    org_name: str,
    tier: str,
    summary: dict[str, Any],
    incidents: list[dict[str, Any]],
    *,
    scope: str = "all",
) -> str:
    """Produces a self-contained, print-to-PDF Executive Savings & Security Receipt."""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    monthly_projected = round(float(summary.get("total_saved_usd", 0.0)) * 30.0, 2)
    live_requests = int(summary.get("live_requests", 0))
    demo_requests = int(summary.get("demo_requests", 0))
    total_requests = int(summary.get("total_requests", 0))
    traffic_source = str(summary.get("traffic_source") or "").strip().lower()
    if traffic_source not in {"simulated", "mixed", "live", "empty"}:
        has_demo_inc = any(bool(inc.get("is_demo")) for inc in incidents)
        has_demo = demo_requests > 0 or has_demo_inc
        has_live = live_requests > 0 or any(not bool(inc.get("is_demo")) for inc in incidents)
        if has_demo and live_requests == 0 and not any(not bool(inc.get("is_demo")) for inc in incidents):
            traffic_source = "simulated"
        elif has_demo and (has_live or total_requests > demo_requests):
            traffic_source = "mixed"
        elif total_requests > 0 or incidents:
            traffic_source = "live"
        else:
            traffic_source = "empty"

    if traffic_source == "simulated":
        sim_turns = demo_requests or total_requests
        title_suffix = " (SIMULATED DEMO DATA)"
        header_source = f"Source: SIMULATED DEMO ({sim_turns} simulated turns)"
        saved_label = "Simulated Spend Saved (Demo)"
        banner_class = "provenance-banner provenance-simulated"
        banner_badge = "SIMULATED / DEMO DATA"
        banner_copy = (
            f"This receipt reflects simulated demo traffic only ({sim_turns} simulated turns, "
            "0 live proxied turns). Do not submit simulated numbers for expense or compliance approval. "
            "Reset the ledger and proxy live agent traffic to generate a verified receipt."
        )
        print_btn_label = "Print / Save Demo PDF (Not for Expense Approval)"
    elif traffic_source == "mixed":
        title_suffix = " (INCLUDES SIMULATED DATA)"
        header_source = f"Source: MIXED ({live_requests} live / {demo_requests} simulated)"
        saved_label = "Combined Spend Saved (Includes Demo)"
        banner_class = "provenance-banner provenance-mixed"
        banner_badge = "MIXED TRAFFIC — INCLUDES SIMULATED DATA"
        banner_copy = (
            f"This receipt combines {live_requests} live proxied turns and {demo_requests} simulated demo turns. "
            "Export with ?scope=live or `cachesurgeon receipt --live-only` for a live-only compliance receipt."
        )
        print_btn_label = "Print / Save PDF (Includes Simulated Data)"
    elif traffic_source == "live":
        live_turns = live_requests or total_requests
        title_suffix = ""
        header_source = f"Source: VERIFIED LIVE PROXY ({live_turns} turns)"
        saved_label = "Verified Spend Saved"
        banner_class = "provenance-banner provenance-live"
        banner_badge = "VERIFIED LIVE PROXY TRAFFIC"
        banner_copy = f"{live_turns} live proxied turns • 0 simulated demo turns."
        print_btn_label = "Print / Save PDF for Expense Approval"
    else:
        title_suffix = ""
        header_source = "Source: NO TRAFFIC RECORDED"
        saved_label = "Verified Spend Saved"
        banner_class = "provenance-banner provenance-empty"
        banner_badge = "NO PROXIED TRAFFIC RECORDED YET"
        banner_copy = (
            "No live non-demo traffic recorded yet."
            if scope == "live"
            else "Point an OpenAI, Anthropic, or Ollama client at CacheSurgeon to record verified savings."
        )
        print_btn_label = "Print / Save PDF for Expense Approval"

    incident_rows = "".join(
        f"""
        <tr>
          <td>{escape(str(inc.get('created_at', ''))[:19].replace('T', ' '))}</td>
          <td><code>{escape(str(inc.get('kind', '')))}</code></td>
          <td>{escape(str(inc.get('severity', '')))}</td>
          <td><span class="source-pill {'source-sim' if inc.get('is_demo') else 'source-live'}">{'SIMULATED' if inc.get('is_demo') else 'Live'}</span></td>
          <td>{escape(str(inc.get('summary', '')))}</td>
        </tr>
        """
        for inc in incidents[:15]
    ) or '<tr><td colspan="5">No security or runaway-loop incidents recorded yet.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>CacheSurgeon — Executive ROI &amp; Security Receipt{title_suffix}</title>
  <style>
    :root {{
      --bg: oklch(0.98 0.005 90);
      --ink: oklch(0.16 0.015 245);
      --muted: oklch(0.45 0.015 245);
      --border: oklch(0.84 0.012 245);
      --emerald: oklch(0.46 0.14 155);
      --emerald-bg: oklch(0.94 0.04 155);
      --amber: oklch(0.48 0.15 65);
      --amber-bg: oklch(0.95 0.05 78);
      --coral: oklch(0.52 0.18 24);
      --coral-bg: oklch(0.95 0.04 24);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      font-family: "Space Grotesk", system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }}
    .sheet {{
      max-width: 56rem;
      margin: 0 auto;
      border: 1px solid var(--border);
      padding: 2rem;
      border-radius: 0.5rem;
    }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
      border-bottom: 2px solid var(--ink);
      padding-bottom: 1rem;
      margin-bottom: 1.25rem;
    }}
    h1 {{ margin: 0; font-size: clamp(1.5rem, 1.25rem + 1.2vw, 2.25rem); letter-spacing: -0.03em; }}
    .meta {{ font-family: ui-monospace, monospace; font-size: 0.875rem; color: var(--muted); }}
    .provenance-banner {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.75rem;
      padding: 0.875rem 1rem;
      border-radius: 0.375rem;
      border: 1.5px solid var(--border);
      margin-bottom: 1.25rem;
      font-size: 0.875rem;
    }}
    .provenance-simulated {{
      border-color: var(--coral);
      background: var(--coral-bg);
    }}
    .provenance-mixed {{
      border-color: var(--amber);
      background: var(--amber-bg);
    }}
    .provenance-live {{
      border-color: var(--emerald);
      background: var(--emerald-bg);
    }}
    .provenance-badge {{
      font-family: ui-monospace, monospace;
      font-size: 0.75rem;
      font-weight: 700;
      padding: 0.25rem 0.5rem;
      border-radius: 0.25rem;
      border: 1px solid currentColor;
      letter-spacing: 0.04em;
    }}
    .provenance-simulated .provenance-badge {{ color: var(--coral); }}
    .provenance-mixed .provenance-badge {{ color: var(--amber); }}
    .provenance-live .provenance-badge {{ color: var(--emerald); }}
    .source-pill {{
      font-family: ui-monospace, monospace;
      font-size: 0.75rem;
      font-weight: 700;
      padding: 0.125rem 0.375rem;
      border-radius: 0.25rem;
      border: 1px solid var(--border);
    }}
    .source-sim {{
      color: var(--amber);
      border-color: var(--amber);
      background: var(--amber-bg);
    }}
    .source-live {{
      color: var(--emerald);
      border-color: var(--emerald);
      background: var(--emerald-bg);
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .metric {{
      border: 1px solid var(--border);
      padding: 1rem;
      border-radius: 0.375rem;
    }}
    .metric-label {{ font-family: ui-monospace, monospace; font-size: 0.75rem; color: var(--muted); text-transform: uppercase; }}
    .metric-val {{ font-family: ui-monospace, monospace; font-size: 1.5rem; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 0.25rem; }}
    .emerald {{ color: var(--emerald); }}
    .amber {{ color: var(--amber); }}
    .coral {{ color: var(--coral); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.875rem; margin-top: 0.75rem; }}
    th, td {{ text-align: left; padding: 0.5rem; border-bottom: 1px solid var(--border); }}
    th {{ font-family: ui-monospace, monospace; font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }}
    .actions {{ margin-top: 1.5rem; display: flex; gap: 0.75rem; }}
    button {{
      min-height: 2.75rem;
      padding: 0.5rem 1rem;
      border-radius: 0.375rem;
      border: 1px solid var(--ink);
      background: var(--ink);
      color: var(--bg);
      font-weight: 600;
      cursor: pointer;
    }}
    @media print {{
      .actions {{ display: none; }}
      body {{ padding: 0; }}
      .sheet {{ border: none; }}
      .provenance-banner, .source-pill {{ print-color-adjust: exact; -webkit-print-color-adjust: exact; }}
    }}
  </style>
</head>
<body>
  <main class="sheet">
    <header>
      <div>
        <h1>CacheSurgeon — ROI &amp; Security Receipt</h1>
        <p class="meta">Organization: {escape(org_name)} • Tier: {escape(tier.upper())} • {escape(header_source)}</p>
      </div>
      <div class="meta">Generated: {generated}</div>
    </header>

    <div class="{banner_class}" role="status">
      <span class="provenance-badge">{escape(banner_badge)}</span>
      <span>{escape(banner_copy)}</span>
    </div>

    <section class="grid">
      <div class="metric">
        <div class="metric-label">{escape(saved_label)}</div>
        <div class="metric-val emerald">${summary.get('total_saved_usd', 0.0):.4f}</div>
        <div class="meta">{summary.get('savings_pct', 0.0)}% reduction • Est. ${monthly_projected:,.2f}/mo at current run-rate</div>
      </div>
      <div class="metric">
        <div class="metric-label">KV Prefix Cache Hit</div>
        <div class="metric-val">{summary.get('cache_hit_pct', 0.0)}%</div>
        <div class="meta">{summary.get('cache_misses_prevented', 0)} broken-prefix misses healed</div>
      </div>
      <div class="metric">
        <div class="metric-label">Secrets Blocked</div>
        <div class="metric-val coral">{summary.get('secrets_redacted', 0)}</div>
        <div class="meta">Zero raw credentials persisted</div>
      </div>
      <div class="metric">
        <div class="metric-label">Runaway Loops Stopped</div>
        <div class="metric-val amber">{summary.get('loops_halted', 0)}</div>
        <div class="meta">{summary.get('total_requests', 0)} total agent turns audited</div>
      </div>
    </section>

    <section>
      <h2>Compliance &amp; Guardrail Incident Log</h2>
      <table>
        <thead>
          <tr><th>Timestamp (UTC)</th><th>Event</th><th>Severity</th><th>Source</th><th>Summary</th></tr>
        </thead>
        <tbody>{incident_rows}</tbody>
      </table>
    </section>

    <div class="actions">
      <button type="button" onclick="window.print()">{escape(print_btn_label)}</button>
    </div>
  </main>
</body>
</html>"""
